#!/usr/bin/env python3
"""Prepare an OPTIONAL internal Weave application; never flash or change firmware settings.

The standalone FAP target is unchanged. The selected Weave checkout is updated. The native target links
the original module engines into firmware flash, retaining their dispatcher
wrappers and ABI checks. The generated copy must be built with the real Weave
firmware and validated on target before any release claim.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GROUPS = {
    'fido': ('fido.c', 'ctaphid.c', 'ctapble.c', 'ctapnfc.c',
             'modules/fido_transport.c', 'modules/fido_store_code.c', 'modules/fido_entry.c'),
    'cards': ('pki.c', 'piv.c', 'openpgp.c', 'modules/card_route.c',
              'modules/rsa_store_code.c', 'modules/cards_entry.c'),
    'backup': ('modules/backup_code.c', 'modules/backup_entry.c'),
}
NATIVE_MANIFEST = '''App(
    appid="flipiam",
    name="FlipIAM",
    apptype=FlipperAppType.APP,
    entry_point="flipiam_app",
    stack_size=5 * 1024,
    requires=["gui", "storage", "weave", "dialogs"],
    icon="I_FlipIAM_10x10",
    order=16,
)
'''
REGISTRY = r'''
#define TAG "FlipIAMModules"
/* These engines are part of the linked firmware image, not SD assets. The
 * original wrapper state/ABI checks below remain intact. No ELF allocations
 * or runtime SD module verification are needed for statically linked code. */
#include <flipper_application/flipper_application.h>
typedef const FlipperAppPluginDescriptor FiNativeManager;
extern const FlipperAppPluginDescriptor* flipiam_fido_ep(void);
extern const FlipperAppPluginDescriptor* flipiam_cards_ep(void);
extern const FlipperAppPluginDescriptor* flipiam_backup_ep(void);
extern const FlipperAppPluginDescriptor* flipiam_companion_ep(void);
extern const FlipperAppPluginDescriptor* flipiam_ui_ep(void);
static FiNativeManager* open_module(const char* id){
    module_failure=FiModuleNone;
    const FlipperAppPluginDescriptor* d=NULL;
    if(!strcmp(id,FI_FIDO_APP_ID))d=flipiam_fido_ep();
    else if(!strcmp(id,FI_CARDS_APP_ID))d=flipiam_cards_ep();
    else if(!strcmp(id,FI_BACKUP_APP_ID))d=flipiam_backup_ep();
    else if(!strcmp(id,FI_COMPANION_APP_ID))d=flipiam_companion_ep();
    else if(!strcmp(id,FI_UI_APP_ID))d=flipiam_ui_ep();
    if(d&&d->appid&&!strcmp(d->appid,id)&&d->ep_api_version==FI_MODULE_ABI&&d->entry_point)return d;
    module_failure=FiModuleAbi;return NULL;
}
static const void* native_get_ep(FiNativeManager* manager,unsigned i){
    return manager&&i==0?manager->entry_point:NULL;
}
static void native_close(FiNativeManager* manager){(void)manager;}
#define FI_MODULE_METRIC(id,phase) FURI_LOG_I(TAG,"FIHW1 native module id=%s phase=%s free=%lu largest=%lu",id,phase,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block())
'''


def read(path):
    return path.read_text(encoding='utf-8')


def write(path, value):
    path.write_text(value, encoding='utf-8', newline='\n')


def transform(src):
    # Alias seulement fct de la table d'entrée ; include headers avant alias
    for group, files in GROUPS.items():
        entry = src / f'modules/{group}_entry.c'
        text = read(entry)
        names = re.findall(r'\.((?:fi_)[a-zA-Z0-9_]+)\s*=\s*\1\b', text)
        if not names or len(set(names)) != len(names):
            raise ValueError(f'Invalid native entry table: {group}')
        header = src / f'modules/native_{group}_names.h'
        declarations = ''.join(f'extern __typeof__({name}) fi_native_{name};\n' for name in names)
        write(header, '#pragma once\n#include "module_api.h"\n' + declarations)
        aliases = ''.join(f'#define {name} fi_native_{name}\n' for name in names)
        for rel in files:
            path = src / rel
            code = read(path)
            # Includes ordinaires avant code ou fragments .inc
            lines = code.splitlines(keepends=True)
            i = 0
            while i < len(lines) and (not lines[i].strip() or
                    lines[i].startswith('#include ') and '.inc"' not in lines[i] or
                    lines[i].startswith('#define FI_STORE_IMPORTS')):
                i += 1
            include = ('modules/' if path.parent == src else '') + header.name
            if path == entry:
                # Seuls symboles à droite renommés ; noms de champs = ABI partagée, jamais macro-renommés
                code = re.sub(r'(\.(fi_[a-zA-Z0-9_]+)\s*=\s*)\2\b',
                              lambda m: m[1]+'fi_native_'+m[2], code)
                lines = code.splitlines(keepends=True)
                lines.insert(i, f'#include "{include}"\n')
            else:
                lines.insert(i, f'#include "{include}"\n'+aliases)
            code = ''.join(lines)
            # Routines communes déjà ds le core ; ne pas les redéfinir
            code = re.sub(r'^#include "modules/(?:fido|pki|piv|openpgp)_common\.inc"\n', '', code, flags=re.M)
            write(path, code)
    path = src / 'modules.c'
    code = read(path)
    start, end = code.index('#define TAG '), code.index('static PluginManager* fido_manager;')
    code = code[:start]+REGISTRY+'\n'+code[end:]
    code = code.replace('#include <flipper_application/plugins/plugin_manager.h>\n', '')
    code = code.replace('#include <loader/firmware_api/firmware_api.h>\n', '')
    code = code.replace('PluginManager*', 'FiNativeManager*')
    code = code.replace('plugin_manager_get_ep(', 'native_get_ep(').replace('plugin_manager_free(', 'native_close(')
    code, count = re.subn(r'open_module\((FI_[A-Z_]+),APP_ASSETS_PATH\("[^"\n]+"\)\)', r'open_module(\1)', code)
    if count != 6:
        raise ValueError('Native module registry did not replace exactly six loader call sites')
    code = code.replace('void fi_modules_close_companion(void){\n    companion_api=NULL;',
                        'void fi_modules_close_companion(void){\n    if(companion_api)companion_api->bind(NULL);\n    companion_api=NULL;')
    write(path, code)
    # FBT natif collecte .c récursif ; core inclus par store_core.c, pas compilé à part
    (src/'store.c').rename(src/'store_impl.inc')
    p = src/'modules/store_core.c'
    write(p, read(p).replace('../store.c', '../store_impl.inc'))
    # Sections ELF FAP seules hors du linker script firmware
    p = src/'compact.h'
    code = read(p).replace('#pragma once', '#pragma once\n#define FI_NATIVE_LINKED 1', 1)
    code = code.replace('#if defined(__arm__) && defined(__GNUC__)\n', '#if defined(__arm__) && defined(__GNUC__) && !defined(FI_NATIVE_LINKED)\n')
    write(p, code)
    p = src/'flipiam.c'
    code = read(p).replace('#ifdef __arm__', '#if defined(__arm__) && !defined(FI_NATIVE_LINKED)')
    # Garder wrappers dispatch prod en compilant la copie native sur host
    for flag in ('FI_UI_DYNAMIC', 'FI_COMPANION_DYNAMIC', 'FI_CARD_ROUTE_DYNAMIC', 'FI_FIDO_POLL_DYNAMIC'):
        code = code.replace(f'#if defined(__arm__) || defined({flag})', f'#if defined(__arm__) || defined(FI_NATIVE_LINKED) || defined({flag})')
    write(p, code)


def layout(weave):
    weave = weave.resolve(strict=True)
    if (weave / 'SConstruct').is_file():
        weave = weave.parent
    firmware = weave / 'firmware'
    if not (weave / 'fbt.py').is_file() or not (firmware / 'SConstruct').is_file():
        raise ValueError('Select the complete Weave project root (fbt.py, VERSION, firmware/)')
    if read(weave / 'VERSION').strip() != '1.0.5':
        raise ValueError('Native integration requires Weave 1.0.5')
    return weave, firmware


def source_hashes(folder):
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob('*')) if p.is_file() and p.name != 'native-source.json'}


def prepare(root, weave):
    root = root.resolve(strict=True)
    weave, firmware = layout(weave)
    # Ce checkout scanne applications/main, pas applications_user
    parent = firmware / 'applications/main'
    registry = parent / 'application.fam'
    icon = firmware / 'assets/icons/Weave/FlipIAM_10x10.png'
    dest = parent / 'flipiam'
    source_headers = root / 'src/backends/weave/include/weave'
    for header in sorted(source_headers.glob('*.h')):
        upstream = firmware / 'applications/services/weave' / header.name
        if header.read_bytes() != upstream.read_bytes():
            raise ValueError(f'Weave API header mismatch: {header.name}')
    if any(path.is_symlink() for path in (root / 'src').rglob('*')):
        raise ValueError('Refusing source symlinks')
    if any(p.is_symlink() for p in (parent, registry, icon, dest, icon.parent)):
        raise ValueError('Refusing symlinked integration paths')
    original = registry.read_bytes()
    old = b'provides=["archive", "weave_packages", "weave_settings"],'
    new = b'provides=["archive", "weave_packages", "weave_settings", "flipiam"],'
    if original.count(old) != 1 or new in original:
        raise ValueError('Expected unmodified Weave 1.0.5 native application registry')
    if dest.exists() or icon.exists():
        raise FileExistsError('Refusing to overwrite existing FlipIAM integration or icon')
    # Seul metapackage défaut modifié ; updater indép. (--extra-int-apps non)
    with tempfile.TemporaryDirectory(prefix='.flipiam-native-', dir=firmware) as work:
        staged = Path(work) / 'flipiam'
        staged.mkdir()
        shutil.copytree(root / 'src', staged / 'src', ignore=shutil.ignore_patterns('__pycache__','runtime','card_setup_entry.c'))
        shutil.copy2(root / 'LICENSE', staged / 'LICENSE')
        transform(staged / 'src')
        write(staged / 'application.fam', NATIVE_MANIFEST)
        icon_bytes = (root / 'assets/flipiam_icon.png').read_bytes()
        write(staged / 'native-source.json', json.dumps({
            'target': 'WEAVE_INTERNAL_APP', 'weave_version': '1.0.5', 'default_enabled': False,
            'arm_build': 'NOT_RUN', 'hardware': 'NOT_RUN', 'files': source_hashes(staged),
            'icon_sha256': hashlib.sha256(icon_bytes).hexdigest(),
            'registry_sha256': hashlib.sha256(original).hexdigest(),
        }, indent=2, sort_keys=True) + '\n')
        # Tout préparé avant le checkout ; rollback des seuls fichiers créés ici si échec
        placed = icon_created = False
        try:
            if registry.read_bytes() != original or dest.exists() or icon.exists():
                raise ValueError('Weave checkout changed during preparation')
            staged.rename(dest)
            placed = True
            with icon.open('xb') as out:
                icon_created = True
                out.write(icon_bytes)
            # Compil native dépasse la limite Flash CPU1 mesurée ; diag activé seulement ds sa copie
            if registry.read_bytes() != original:
                raise ValueError('Weave registry changed during preparation')
        except BaseException:
            if placed:
                shutil.rmtree(dest)
            if icon_created:
                icon.unlink()
            raise
    return dest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('weave',type=Path,help='complete Weave project checkout, not the SDK')
    args=parser.parse_args()
    try:
        dest=prepare(ROOT,args.weave)
    except (OSError,ValueError) as exc:
        parser.exit(1,f'Native preparation failed: {exc}\n')
    print(f'Prepared internal application: {dest}')
    print('No firmware build or flash performed. FlipIAM is staged but not enabled in the default firmware. Use python fbt.py flash-diagnostic from the Weave project root for an isolated test.')

if __name__=='__main__':
    main()
