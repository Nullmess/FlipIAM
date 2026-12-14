#!/usr/bin/env python3
"""Inspect ARM FAP sections and embedded native modules."""
import argparse
import csv
from collections import Counter
import re
import hashlib
import json
from pathlib import Path
import struct
import sys

MODULES = ('plugins/flipiam_fido.fal', 'plugins/flipiam_cards.fal', 'plugins/flipiam_backup.fal', 'plugins/flipiam_companion.fal', 'plugins/flipiam_ui.fal', 'plugins/flipiam_card_setup.fal')
SEAL_MAGIC = b'FI-FAL-SHA256-04'
SEAL_SIZE = len(SEAL_MAGIC) + 40 * len(MODULES)
RUNTIME_ASSET = "runtime/flipiam.fap"
RUNTIME_MAGIC = b"FI-RUNTIME-SHA01"
RUNTIME_SIZE = 48
CARD_RUNTIME_ASSET = "runtime/cards.fap"
CARD_RUNTIME_MAGIC = b"FI-CARD-RUN-SH01"
CARD_RUNTIME_REQUIRED_SECTIONS = frozenset((".text", ".fi_cr_storage", ".fi_cr_pki", ".fi_cr_piv", ".fi_cr_pgp", ".fi_cr_records", ".fi_cr_ccid"))
RUNTIME_SPECS = ((RUNTIME_ASSET, ".fi_runtime", RUNTIME_MAGIC), (CARD_RUNTIME_ASSET, ".fi_card_runtime", CARD_RUNTIME_MAGIC))
# Runtime exclusif mappé à part ; refuser régression vs alloc contiguë 52 Kio d'origine
RUNTIME_MAX_SECTION = 24 * 1024
RUNTIME_REQUIRED_SECTIONS = frozenset(('.text', '.fi_rt_storage', '.fi_rt_parse', '.fi_rt_exec', '.fi_rt_cm', '.fi_rt_records', '.fi_rt_hid'))

def sections(data):
    if len(data) < 52 or data[:7] != b'\x7fELF\x01\x01\x01':
        raise ValueError('not a little-endian ELF32 file')
    if struct.unpack_from('<HH', data, 16) != (1, 40):
        raise ValueError('not a relocatable ARM ELF')
    offset = struct.unpack_from('<I', data, 32)[0]
    width, count, strings = struct.unpack_from('<HHH', data, 46)
    if width != 40 or not count or strings >= count or offset + width * count > len(data):
        raise ValueError('invalid ELF section table')
    headers = [struct.unpack_from('<10I', data, offset + i * width) for i in range(count)]
    def payload(h):
        if h[4] + h[5] > len(data):
            raise ValueError('truncated ELF section')
        return data[h[4]:h[4] + h[5]]
    if headers[strings][1] != 3:
        raise ValueError('invalid section name table')
    names = payload(headers[strings])
    result = []
    for h in headers:
        end = names.find(b'\0', h[0])
        if end < 0:
            raise ValueError('invalid section name')
        name = names[h[0]:end].decode('ascii')
        result.append((name, h[2], h[5], None if h[1] == 8 else payload(h)))
    named = [name for name, _, _, _ in result if name]
    if len(named) != len(set(named)):
        raise ValueError('duplicate ELF section name')
    return result

def assets(data):
    if data is None:
        raise ValueError('missing embedded assets')
    pos = 0
    def take(n):
        nonlocal pos
        if n > len(data) - pos:
            raise ValueError('truncated embedded assets')
        value = data[pos:pos+n]
        pos += n
        return value
    def u32():
        return struct.unpack('<I', take(4))[0]
    def name():
        raw = take(u32())
        if not raw.endswith(b'\0') or b'\0' in raw[:-1]:
            raise ValueError('invalid asset name')
        return raw[:-1].decode('ascii')
    if (u32(), u32()) != (0x4F4C5A44, 1):
        raise ValueError('unknown asset bundle format')
    dirs, files = u32(), u32()
    take(u32())
    for _ in range(dirs):
        name()
    result = {}
    for _ in range(files):
        path = name()
        if path in result:
            raise ValueError('duplicate asset: ' + path)
        result[path] = take(u32())
    if pos != len(data):
        raise ValueError('unexpected trailing asset data')
    return result

def embed_runtime(data, runtime, card_runtime=None):
    """Append the child to the non-allocated SDK asset bundle, preserving
    all ELF section indices, symbols and relocation offsets."""
    items=sections(data)
    indices=[i for i,(n,_,_,_) in enumerate(items) if n=='.fapassets']
    if len(indices)!=1 or not any(n=='.fi_runtime' for n,_,_,_ in items):
        raise ValueError('missing runtime asset container or seal')
    i=indices[0]
    if items[i][1]&2:raise ValueError('asset bundle must not be allocated')
    children={RUNTIME_ASSET:runtime}
    if card_runtime is not None:children[CARD_RUNTIME_ASSET]=card_runtime
    members=assets(items[i][3])
    if set(members)!=set(MODULES):raise ValueError('unexpected existing assets')
    for path,section,magic in RUNTIME_SPECS:
        if bool(path in children)!=any(n==section for n,_,_,_ in items):raise ValueError('missing runtime asset or seal: '+path)
        if path not in children:continue
        child=children[path]
        if not child or len(child)>512*1024:raise ValueError('invalid runtime size')
        if any(n in ('.fapassets','.fi_runtime','.fi_card_runtime') for n,_,_,_ in sections(child)):
            raise ValueError('runtime must be a standalone leaf image')
        members[path]=child
    dirs=sorted({p.rsplit('/',1)[0] for p in members})
    signature=hashlib.md5()
    body=bytearray()
    for d in dirs:
        n=d.encode('ascii')+b'\0';body+=struct.pack('<I',len(n))+n;signature.update(n)
    for path,content in sorted(members.items()):
        n=path.encode('ascii')+b'\0';body+=struct.pack('<I',len(n))+n+struct.pack('<I',len(content))+content;signature.update(n);signature.update(content)
    blob=struct.pack('<5I',0x4F4C5A44,1,len(dirs),len(members),16)+signature.digest()+body
    result=bytearray(data);table=struct.unpack_from('<I',data,32)[0]
    # Ancien payload assets non alloué ; réutiliser en padding puis ajouter bundle
    old_offset,old_size=struct.unpack_from('<II',data,table+i*40+16)
    result[old_offset:old_offset+old_size]=bytes(old_size)
    result+=bytes((-len(result))%4);offset=len(result);result+=blob
    struct.pack_into('<II',result,table+i*40+16,offset,len(blob))
    return bytes(result)


def footprint(items):
    allocated = [(name, size) for name, flags, size, _ in items
                 if flags & 2 and size and not name.startswith(('.ARM.', '.rel.ARM.', '.fast.rel.ARM.'))]
    if not allocated:
        raise ValueError('ELF has no loadable sections')
    return sum(size for _, size in allocated), max(allocated, key=lambda x: x[1])

def inspect(data):
    main = sections(data)
    bundle = assets(next((payload for name, _, _, payload in main if name == '.fapassets'), None))
    result = {'flipiam.fap': footprint(main)}
    for path in MODULES:
        if path not in bundle:
            raise ValueError('missing embedded module: ' + path)
        result[path] = footprint(sections(bundle[path]))
    for path,_,_ in RUNTIME_SPECS:
        if path in bundle:result[path]=footprint(sections(bundle[path]))
    return result

def preload_sections(items):
    """Sections actually reserved during the upstream ELF preload phase.

    Fast relocation payloads are temporarily loaded even without SHF_ALLOC.
    Ordinary relocation records are read from the ELF file during mapping.
    """
    return {name: size for name, flags, size, _ in items if size and
            not name.startswith(('.ARM.', '.rel.ARM.', '.fast.rel.ARM.')) and
            (flags & 2 or name.startswith('.fast.rel'))}


def stream_relocations(data, rewrite=True):
    """Use ordinary on-disk REL records instead of equivalent fast tables.

    Only disable tables with a valid SHT_REL counterpart and exact relocation
    equivalence. Preserve all section indexes, offsets and file contents except
    the section-name prefix; the stock loader ignores the renamed payload.
    Do not touch embedded FAL bytes. Ambiguous or unsupported tables stay fast.
    """
    items = sections(data)
    indexes = {name: i for i, (name, _, _, _) in enumerate(items)}
    table = struct.unpack_from('<I', data, 32)[0]
    headers = [struct.unpack_from('<10I', data, table+i*40) for i in range(len(items))]
    strings_index = struct.unpack_from('<H', data, 50)[0]
    strings_start = headers[strings_index][4]
    result = bytearray(data)
    changes = {}
    for i, (name, flags, _, payload) in enumerate(items):
        ignored = name.startswith('.skip.rel')
        if not (ignored or name.startswith('.fast.rel')) or name.startswith(('.fast.rel.ARM.', '.skip.rel.ARM.')):
            continue
        destination = name[9:]
        target = indexes.get(destination)
        rel = indexes.get('.rel' + destination)
        if target is None or rel is None or flags or headers[i][1] != 1:
            if ignored:
                raise ValueError('invalid disabled fast relocation: ' + name)
            continue
        h = headers[rel]
        if (h[1] != 9 or not h[2] & 0x40 or h[7] != target or h[9] != 8 or
                h[5] % 8 or h[6] >= len(headers) or not items[target][1] & 2):
            if ignored:
                raise ValueError('invalid ordinary relocation counterpart: ' + name)
            continue
        sym = headers[h[6]]
        if sym[1] != 2 or sym[9] != 16 or sym[5] % 16 or sym[6] >= len(headers) or headers[sym[6]][1] != 3:
            raise ValueError('invalid relocation symbol table: ' + name)
        symbols, names = items[h[6]][3], items[sym[6]][3]
        ordinary = []
        supported = True
        for offset, info in struct.iter_unpack('<II', items[rel][3]):
            typ, idx = info & 255, info >> 8
            if idx >= sym[5]//16 or typ not in (2, 3, 10, 28, 30, 38, 47, 48) or offset+4 > items[target][2]:
                supported = False; break
            noff, value, _, _, _, shndx = struct.unpack_from('<IIIBBH', symbols, idx*16)
            if shndx:
                if shndx >= len(items) or not items[shndx][1] & 2 or (value & ~1) > items[shndx][2]:
                    supported = False; break
                key = (True, shndx, value)
            else:
                end = names.find(b'\0', noff)
                if not noff or end < 0:
                    supported = False; break
                key = (False, symbol_hash(names[noff:end].decode('ascii')), 0)
            ordinary.append((offset, typ, key))
        if not supported or len({r[0] for r in ordinary}) != len(ordinary):
            if ignored:
                raise ValueError('unsupported disabled relocation table: ' + name)
            continue
        if payload is None or len(payload) < 5 or payload[0] != 1:
            raise ValueError('invalid fast relocation table: ' + name)
        pos, fast = 5, []
        count = struct.unpack_from('<I', payload, 1)[0]
        for _ in range(count):
            if len(payload)-pos < 9:
                raise ValueError('truncated fast relocation table: ' + name)
            typ, key = struct.unpack_from('<BI', payload, pos); pos += 5
            local = bool(typ & 128); value = 0
            if local:
                if len(payload)-pos < 8:
                    raise ValueError('truncated local relocation: ' + name)
                value = struct.unpack_from('<I', payload, pos)[0]; pos += 4
            n = struct.unpack_from('<I', payload, pos)[0]; pos += 4
            if n > (len(payload)-pos)//3:
                raise ValueError('truncated fast relocation offsets: ' + name)
            for _ in range(n):
                offset = int.from_bytes(payload[pos:pos+3], 'little'); pos += 3
                fast.append((offset, typ & 127, (local, key, value)))
        if pos != len(payload) or Counter(fast) != Counter(ordinary):
            raise ValueError('fast and ordinary relocations differ: ' + name)
        if not ignored and rewrite and ordinary:
            replacement = '.skip.rel' + destination
            if replacement in indexes:
                raise ValueError('duplicate disabled relocation section: ' + name)
            start = strings_start + headers[i][0]
            # 2 préfixes = 9 o ASCII ; index et offsets sections inchangés
            result[start:start+9] = b'.skip.rel'
            changes[i] = replacement
    updated = bytes(result)
    if changes:
        expected = [changes.get(i, item[0]) for i, item in enumerate(items)]
        if [item[0] for item in sections(updated)] != expected:
            raise ValueError('relocation section rename affected another ELF name')
    return updated


def build_metrics(data, stack=5120, worker=7168, *, weave_streaming=False):
    """Static footprint scenarios, not a device RAM/stack-fit guarantee."""
    main = sections(data)
    bundle = assets(next((payload for name, _, _, payload in main if name == '.fapassets'), None))
    sizes = inspect(data)
    images = {}
    for name, (total, (largest_name, largest)) in sizes.items():
        raw = data if name == 'flipiam.fap' else bundle[name]
        allocated = {n: size for n, flags, size, _ in sections(raw)
                     if flags & 2 and size and not n.startswith(('.ARM.', '.rel.ARM.', '.fast.rel.ARM.'))}
        preload = preload_sections(sections(raw))
        # Weave 1.0.5 stocke offsets REL fast (pas les tables) ; défaut prudent
        if weave_streaming:
            preload = {n: size for n, size in preload.items()
                       if n in allocated or not n.startswith('.fast.rel')}
        fast_bytes = sum(size for n, size in preload.items() if n.startswith('.fast.rel') and n not in allocated)
        preload_largest_name, preload_largest = max(preload.items(), key=lambda x: x[1])
        images[name] = {'file_bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
                        'loadable_bytes': total, 'sections': allocated,
                        'largest_section': largest_name, 'largest_section_bytes': largest,
                        'weave_contiguous_precheck_bytes': largest + 1024,
                        'preload_sections': preload, 'preload_bytes': sum(preload.values()),
                        'preload_fast_relocation_bytes': fast_bytes,
                        'preload_largest_section': preload_largest_name,
                        'preload_largest_section_bytes': preload_largest,
                        'preload_contiguous_precheck_bytes': preload_largest + 1024,
                        'streamed_relocation_table_bytes': sum(size for n, _, size, _ in sections(raw) if n.startswith('.skip.rel'))}
    main_bytes = images['flipiam.fap']['loadable_bytes']
    module_bytes = [images[n]['loadable_bytes'] for n in MODULES]
    result = {'schema': 2, 'loader_model': 'weave-1.0.5-streaming' if weave_streaming else 'conservative-generic', 'images': images, 'main_stack_bytes': stack,
            'largest_worker_stack_bytes': worker,
            'static_one_module_plus_stacks_bytes': main_bytes + max(module_bytes) + stack + worker,
            'static_all_modules_plus_stacks_bytes': main_bytes + sum(module_bytes) + stack + worker,
            'limitations': 'Static and preload section sums exclude dynamic allocations, alignment, loader metadata, mapping caches, trampolines, RTOS and firmware usage; not a RAM-fit or stack high-water guarantee.'}

    raw = next((p for n, _, _, p in main if n == '.fi_budget'), None)
    if raw is not None:
        if len(raw) not in (52,64):
            raise ValueError('invalid target budget section')
        magic,*values = struct.unpack('<'+str(len(raw)//4)+'I',raw)
        if magic != (0x32424946 if len(raw)==64 else 0x31424946) or any(not v or v>65536 for v in values):
            raise ValueError('invalid target budget values')
        fields = dict(zip(('app','model','pin_job','hid','ble','nfc','card','companion','pin_stack','fido_stack','refs','backup_list','piv_slot','pgp_slot','challenge_slot'), values))
        if fields['fido_stack'] != worker:
            raise ValueError('target worker stack differs from configured stack')
        base = main_bytes+stack+fields['app']+fields['model']
        scenarios = {'startup': max(images['flipiam.fap']['preload_bytes'],base),
                     'pin': base+fields['refs']+fields['pin_job']+fields['pin_stack']}
        scenarios['vault_crud'] = base + fields['pin_job'] + worker
        setup=images['plugins/flipiam_card_setup.fal']
        scenarios['card_setup']=max(base+setup['preload_bytes'],base+setup['loadable_bytes']+fields['pin_job']+worker)
        modes = [('fido_usb','fido',fields['hid'],True),('fido_ble','fido',fields['ble'],True),('fido_nfc','fido',fields['hid']+fields['nfc'],True),('cards','cards',fields['card'],True),('backup','backup',0,True),('companion','companion',fields['companion'],False),('ui_action','ui',0,False)]
        for mode,module,state,job in modes:
            info=images['plugins/flipiam_'+module+'.fal']
            mode_base=base+fields['refs']
            scenarios[mode]=max(mode_base+info['preload_bytes'],mode_base+info['loadable_bytes']+state+(fields['pin_job']+worker if job else 0)+(fields['backup_list'] if mode=='backup' else 0))
        if magic==0x32424946:
            cards=images['plugins/flipiam_cards.fal']; ui=images['plugins/flipiam_ui.fal']
            card_base=base+fields['refs']+fields['card']
            job_bytes=fields['pin_job']+worker
            for name,state in [('piv_single',fields['piv_slot']),('piv_profile',4*fields['piv_slot']),('openpgp_profile',3*fields['pgp_slot']),('ssh_profile',4*fields['pgp_slot'])]:
                scenarios[name]=max(card_base+state+cards['preload_bytes'],card_base+state+cards['loadable_bytes']+max(job_bytes,ui['preload_bytes']))
            scenarios['challenge']=card_base+fields['challenge_slot']+max(job_bytes,ui['preload_bytes'])
            scenarios['cards']=max(scenarios[name] for name in ('piv_single','piv_profile','openpgp_profile','ssh_profile'))
            for name,state in [('fido_usb',fields['hid']),('fido_ble',fields['ble']),('fido_nfc',fields['hid']+fields['nfc'])]:
                fido=images['plugins/flipiam_fido.fal']
                scenarios[name]=max(scenarios[name],base+fields['refs']+state+fido['loadable_bytes']+ui['preload_bytes'])
            backup=images['plugins/flipiam_backup.fal']
            scenarios['pin_recovery']=scenarios['pin']+backup['preload_bytes']
        if RUNTIME_ASSET in images:
            child=images[RUNTIME_ASSET]
            child_base=child['loadable_bytes']+stack+fields['app']+fields['model']
            for name,state in [('fido_usb',fields['hid']),('fido_ble',fields['ble']),('fido_nfc',fields['hid']+fields['nfc'])]:
                # Main et child exclusifs, preload inclus
                scenarios[name]=max(scenarios['startup'],child['preload_bytes'],child_base+state+fields['pin_job']+worker)
            result['fido_execution']='exclusive-fap'
        if CARD_RUNTIME_ASSET in images and magic==0x32424946:
            child=images[CARD_RUNTIME_ASSET]
            child_base=child['loadable_bytes']+stack+fields['app']+fields['model']
            # Provisioning charge réf temporairement, efface avant USB ; worker joint avant alloc slot
            for name,state,profile in [('piv_single',fields['piv_slot'],False),('pki_single',fields['piv_slot'],False),('openpgp_single',fields['pgp_slot'],False),('piv_profile',4*fields['piv_slot'],True),('openpgp_profile',3*fields['pgp_slot'],True),('ssh_profile',4*fields['pgp_slot'],True)]:
                slot_base=child_base+fields['card']+state
                scenarios[name]=max(scenarios['startup'],child['preload_bytes'],slot_base+fields['pin_job']+worker,slot_base+(fields['refs'] if profile else 0))
            scenarios['cards']=max(scenarios[name] for name in ('piv_single','pki_single','openpgp_single','piv_profile','openpgp_profile','ssh_profile'))
            result['card_execution']='exclusive-fap'
        result.update(target_struct_bytes=fields,mode_lower_bounds_bytes=scenarios)
    return result


def enforce_budgets(metrics, max_static=None, max_section=None):
    if max_static is not None and metrics['static_all_modules_plus_stacks_bytes'] > max_static:
        raise ValueError('all-modules static footprint plus stacks exceeds budget')
    if max_section is not None:
        for name, info in metrics['images'].items():
            if info['preload_largest_section_bytes'] > max_section:
                raise ValueError(name + ': largest preloaded section exceeds budget')


def positive_bytes(value):
    size = int(value)
    if size <= 0:
        raise argparse.ArgumentTypeError('budget must be positive bytes')
    return size


def seal(data):
    """Pin the exact embedded FAL bytes in a loadable section, without changing
    ELF layout or relocation offsets. Reject malformed or unrecognized packages."""
    items = sections(data)
    matches = [i for i, item in enumerate(items) if item[0] == '.fi_manifest']
    if len(matches) != 1:
        raise ValueError('expected one module manifest section')
    index = matches[0]
    _, flags, size, old = items[index]
    if not flags & 2 or size != SEAL_SIZE or old is None or not old.startswith(SEAL_MAGIC):
        raise ValueError('invalid module manifest section')
    bundle = assets(next((payload for name, _, _, payload in items if name == '.fapassets'), None))
    expected = bytearray(SEAL_MAGIC)
    for path in MODULES:
        content = bundle.get(path)
        if not content or len(content) > 512 * 1024:
            raise ValueError('missing or oversized module: ' + path)
        sections(content)
        expected.extend(hashlib.sha256(content).digest())
    for path in MODULES:
        sizes = preload_sections(sections(bundle[path]))
        if not sizes or sum(sizes.values()) > 512*1024:
            raise ValueError('invalid module preload budget: '+path)
        expected.extend(struct.pack('<II', sum(sizes.values()), max(sizes.values())))
    # Re-scellage interdit sur manifest déjà scellé ; placeholder frais seul
    if any(old[len(SEAL_MAGIC):]) and old != expected:
        raise ValueError('module manifest does not match bundled assets')
    table = struct.unpack_from('<I', data, 32)[0]
    offset = struct.unpack_from('<I', data, table + index * 40 + 16)[0]
    result = bytearray(data)
    result[offset:offset+size] = expected
    for path,section,magic in RUNTIME_SPECS:
        runtime_seals=[i for i,(n,_,_,_) in enumerate(items) if n==section]
        if bool(runtime_seals)!=(path in bundle):raise ValueError('missing runtime seal or asset: '+path)
        if runtime_seals:
            ri=runtime_seals[0];_,flags,size,old=items[ri]
            if not flags&2 or size!=RUNTIME_SIZE or old is None or not old.startswith(magic):raise ValueError('invalid runtime seal: '+path)
            child=bundle[path]
            if not child or len(child)>512*1024 or any(n in ('.fapassets','.fi_runtime','.fi_card_runtime') for n,_,_,_ in sections(child)):raise ValueError('invalid nested runtime')
            expected=magic+hashlib.sha256(child).digest()
            if any(old[len(magic):]) and old!=expected:raise ValueError('runtime seal does not match bundled image: '+path)
            off=struct.unpack_from('<I',data,table+ri*40+16)[0];result[off:off+size]=expected
    return bytes(result)

def symbol_hash(name):
    value = 5381
    for ch in name.encode('ascii'):
        value = (value * 33 + ch) & 0xffffffff
    return value


def sdk_exports(path):
    with Path(path).open(newline='', encoding='utf-8') as stream:
        rows = list(csv.DictReader(stream))
    versions = [r['name'] for r in rows if r['entry'] == 'Version' and r['status'] == '+']
    if len(versions) != 1 or not re.fullmatch(r'[0-9]+\.[0-9]+', versions[0]):
        raise ValueError('SDK has no unique approved ABI version')
    version = tuple(map(int, versions[0].split('.')))
    if any(n > 65535 for n in version):
        raise ValueError('SDK version out of range')
    exports = {r['name'] for r in rows if r['entry'] in ('Function', 'Variable') and r['status'] == '+'}
    if not exports:
        raise ValueError('empty SDK export table')
    return version, exports


def private_exports(source):
    code = Path(source).read_text()
    table = re.search(r'static const FiPrivateSymbol private_symbols\[\]=\{(.*?)\n\};', code, re.S)
    if not table:
        raise ValueError('no private module resolver table')
    pairs = re.findall(r'\{0x([0-9a-fA-F]+)u,\s*\(uintptr_t\)&([A-Za-z_][A-Za-z0-9_]*)\},', table.group(1))
    if len(pairs) != len(table.group(1).strip().splitlines()) or [int(h,16) for h,_ in pairs] != sorted(int(h,16) for h,_ in pairs):
        raise ValueError('malformed or unsorted private resolver table')
    if not pairs:
        raise ValueError('no private module resolver exports')
    exports = set()
    for value, name in pairs:
        if int(value, 16) != symbol_hash(name) or name in exports:
            raise ValueError('invalid private resolver entry: ' + name)
        exports.add(name)
    return exports


def hash_table(names):
    result = {}
    for name in names:
        h = symbol_hash(name)
        if h in result and result[h] != name:
            raise ValueError(f'GNU hash collision: {name} / {result[h]}')
        result[h] = name
    return result


def check_image(data, label, version, exports, expected_stack, private=()):
    items = sections(data)
    by_name = {name: (flags, size, content) for name, flags, size, content in items}
    meta = by_name.get('.fapmeta', (0, 0, None))[2]
    if meta is None or len(meta) != 85:
        raise ValueError(label + ': missing or invalid FAP metadata')
    magic, fmt, minor, major, target, stack, appver = struct.unpack_from('<IIHHHHI', meta)
    if (magic, fmt, major, minor, target, stack) != (0x52474448, 1, *version, 7, expected_stack):
        raise ValueError(label + ': incorrect ABI, target or stack in FAP metadata')
    # Sans la note, loader Weave refuse une API majeure différente
    if '.note.weaveportable' not in by_name:
        raise ValueError(label + ': missing Weave portable marker')
    if expected_stack and (appver != 0x10000 or meta[20:52].split(b'\0', 1)[0] != b'FlipIAM'):
        raise ValueError(label + ': incorrect application version/name')
    text = by_name.get('.text', (0, 0, None))
    entry = struct.unpack_from('<I', data, 24)[0]
    if text[0] & 6 != 6 or not (entry & 1) or (entry & ~1) >= text[1]:
        raise ValueError(label + ': invalid Thumb entry in .text')
    table = struct.unpack_from('<I', data, 32)[0]
    headers = [struct.unpack_from('<10I', data, table+i*40) for i in range(len(items))]
    imports = set()
    hashes = hash_table(exports)
    # uFBT garde relocations ordinaires + sections fast ; vérif imports nommés + hashes
    for i, header in enumerate(headers):
        if header[1] != 2:
            continue
        if header[6] >= len(items) or headers[header[6]][1] != 3 or header[9] != 16 or header[5] % 16:
            raise ValueError(label + ': invalid symbol table')
        strings = items[header[6]][3]
        for off in range(16, header[5], 16):
            nameoff, _, _, info, _, shndx = struct.unpack_from('<IIIBBH', items[i][3], off)
            if shndx or not nameoff or info >> 4 == 0:
                continue
            end = strings.find(b'\0', nameoff)
            if end < 0:
                raise ValueError(label + ': invalid symbol name')
            name = strings[nameoff:end].decode('ascii')
            if name not in exports:
                raise ValueError(label + ': unresolved import ' + name)
            imports.add(name)
    # Sections REL ordinaires utilisées si pas de fast ; vérifier types et bornes de relocation
    for i, header in enumerate(headers):
        name, _, _, payload = items[i]
        if header[1] not in (9, 4) or name.startswith(('.rel.ARM.', '.rela.ARM.')):
            continue
        if header[7] >= len(items):
            raise ValueError(label + ': invalid relocation destination')
        target_name, flags, size, _ = items[header[7]]
        if not flags & 2:
            continue
        if name != '.rel' + target_name or header[1] != 9 or header[9] != 8 or header[5] % 8 or header[6] >= len(items) or headers[header[6]][1] != 2:
            raise ValueError(label + ': invalid ARM REL section ' + name)
        if '.fast.rel' + target_name in by_name:
            continue
        for off in range(0, len(payload), 8):
            offset, info = struct.unpack_from('<II', payload, off)
            typ = info & 255
            if info >> 8 >= headers[header[6]][5]//16 or typ not in (0,2,3,10,28,30,38,47,48) or (typ and offset+4 > size):
                raise ValueError(label + ': invalid ordinary relocation')
            if typ in (10, 28, 30):
                symtab = items[header[6]][3]
                symoff = (info >> 8)*16
                nameoff, _, _, _, _, shndx = struct.unpack_from('<IIIBBH', symtab, symoff)
                if not shndx:
                    strings = items[headers[header[6]][6]][3]
                    end = strings.find(b'\0', nameoff)
                    if end < 0 or strings[nameoff:end].decode('ascii') not in private:
                        raise ValueError(label + ': short branch to non-private firmware import')
                elif shndx >= len(items) or items[shndx][1] & 6 != 6:
                    raise ValueError(label + ': short branch outside executable section')
    fast_count = 0
    for name, _, _, payload in items:
        if not name.startswith('.fast.rel') or name.startswith('.fast.rel.ARM.'):
            continue
        destination = by_name.get(name[len('.fast.rel'):])
        if destination is None or not destination[0] & 2 or payload is None or len(payload) < 5 or payload[0] != 1:
            raise ValueError(label + ': malformed fast relocation section ' + name)
        count = struct.unpack_from('<I', payload, 1)[0]
        pos = 5
        for _ in range(count):
            if len(payload)-pos < 9:
                raise ValueError(label + ': truncated fast relocation')
            typ = payload[pos]; key = struct.unpack_from('<I', payload, pos+1)[0]; pos += 5
            if typ & 0x80:
                if len(payload)-pos < 8 or key >= len(items) or not items[key][1] & 2:
                    raise ValueError(label + ': invalid local relocation section')
                value = struct.unpack_from('<I', payload, pos)[0]; pos += 4
                if (value & ~1) > items[key][2]:
                    raise ValueError(label + ': invalid local relocation value')
                if typ & 127 in (10, 28, 30) and items[key][1] & 6 != 6:
                    raise ValueError(label + ': short branch outside executable section')
            elif typ & 127:
                if key not in hashes:
                    raise ValueError(label + f': unresolved fast relocation hash {key:08x}')
                imports.add(hashes[key])
                if typ & 127 in (10, 28, 30) and hashes[key] not in private:
                    raise ValueError(label + ': short branch to non-private firmware import')
            if typ & 127 not in (0, 2, 3, 10, 28, 30, 38, 47, 48):
                raise ValueError(label + ': unsupported ARM relocation type ' + str(typ & 127))
            n = struct.unpack_from('<I', payload, pos)[0]; pos += 4
            if n > (len(payload)-pos)//3:
                raise ValueError(label + ': truncated relocation offsets')
            for _ in range(n):
                offset = int.from_bytes(payload[pos:pos+3], 'little'); pos += 3
                if typ & 127 and offset + 4 > destination[1]:
                    raise ValueError(label + ': out-of-bounds relocation')
                fast_count += 1
        if pos != len(payload):
            raise ValueError(label + ': trailing fast relocation data')
    return len(imports), fast_count


def validate_runtime_layout(data, required=RUNTIME_REQUIRED_SECTIONS):
    allocated = {name: size for name, flags, size, _ in sections(data)
                 if flags & 2 and size and not name.startswith('.ARM.')}
    missing = required - allocated.keys()
    if missing:
        raise ValueError('exclusive runtime linker partition missing: ' + ', '.join(sorted(missing)))
    large = {name: size for name, size in allocated.items() if size > RUNTIME_MAX_SECTION}
    if large:
        raise ValueError('exclusive runtime contiguous section limit exceeded: ' + str(large))
    return max(allocated.values())


def validate_package(data, api_csv, resolver, stack=5120, worker=7168):
    version, exports = sdk_exports(api_csv)
    private = private_exports(resolver)
    if private & exports:
        raise ValueError('private resolver shadows SDK exports')
    hash_table(exports | private)
    if seal(data) != data:
        raise ValueError('unsealed module manifest')
    stream_relocations(data, rewrite=False)
    items = sections(data)
    bundle = assets(next((p for n, _, _, p in items if n == '.fapassets'), None))
    checked = {'flipiam.fap': check_image(data, 'flipiam.fap', version, exports, stack)}
    for name in MODULES:
        checked[name] = check_image(bundle[name], name, version, exports | private, 0, private)
    for path,_,_ in RUNTIME_SPECS:
        if path in bundle:
            validate_runtime_layout(bundle[path], RUNTIME_REQUIRED_SECTIONS if path==RUNTIME_ASSET else CARD_RUNTIME_REQUIRED_SECTIONS)
            stream_relocations(bundle[path],rewrite=False)
            checked[path]=check_image(bundle[path],path,version,exports,stack)
    sizes = inspect(data)
    for name, (total, (section, largest)) in sizes.items():
        print(f'{name}: loadable={total} bytes; largest={section} ({largest}); imports={checked[name][0]}; fast relocations={checked[name][1]}')
    peak = sizes['flipiam.fap'][0] + max(sizes[name][0] for name in MODULES) + stack + worker
    print(f'ABI {version[0]}.{version[1]}, f7; main stack={stack}, largest configured worker stack={worker}; static + one largest module + stacks={peak} bytes')
    metrics = build_metrics(data, stack, worker)
    print(f"Static + all modules + stacks={metrics['static_all_modules_plus_stacks_bytes']} bytes (conservative section sum)")
    for name, info in metrics['images'].items():
        print(f"{name}: preload={info['preload_bytes']} bytes; largest preload={info['preload_largest_section']} ({info['preload_largest_section_bytes']} bytes); fast tables={info['preload_fast_relocation_bytes']} bytes; streamed tables={info['streamed_relocation_table_bytes']} bytes")
    if 'mode_lower_bounds_bytes' in metrics:
        print('Target structure sizes:', metrics['target_struct_bytes'])
        print('Mode lower bounds (before margin):', metrics['mode_lower_bounds_bytes'])
    print(metrics['limitations'])
    return checked

def report(path):
    for name, (total, (section, largest)) in inspect(Path(path).read_bytes()).items():
        print(f'{name}: loadable={total} bytes; largest={section} ({largest} bytes); '
              f'Weave contiguous precheck={largest + 1024} bytes')
    for name, info in build_metrics(Path(path).read_bytes())['images'].items():
        print(f"{name}: preload={info['preload_bytes']} bytes; largest contiguous precheck={info['preload_contiguous_precheck_bytes']} bytes; streamed tables={info['streamed_relocation_table_bytes']} bytes")
    print('Section estimates only; excludes heap allocations, stack, mapping caches and loader overhead.')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fap', type=Path)
    parser.add_argument('--api-csv', type=Path, help='validate sealed package against this SDK export table')
    parser.add_argument('--json', action='store_true', help='emit static metrics as JSON (no SDK validation)')
    parser.add_argument('--max-static-bytes', type=positive_bytes)
    parser.add_argument('--max-section-bytes', type=positive_bytes)
    args = parser.parse_args()
    try:
        data = args.fap.read_bytes()
        metrics = build_metrics(data)
        enforce_budgets(metrics, args.max_static_bytes, args.max_section_bytes)
        if args.json and args.api_csv:
            raise ValueError('--json and --api-csv are separate report modes')
        if args.json:
            print(json.dumps(metrics, indent=2, sort_keys=True))
        elif args.api_csv:
            validate_package(args.fap.read_bytes(), args.api_csv, Path(__file__).resolve().parents[1]/'src/modules.c')
        else:
            report(args.fap)
    except (ValueError, OSError, struct.error) as exc:
        print(f'FlipIAM memory report: {exc}', file=sys.stderr)
        sys.exit(1)
