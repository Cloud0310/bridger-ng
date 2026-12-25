project('bridger-ng', 'c', version: '1.0', meson_version: '>=1.3',
        default_options: ['c_std=c23', 'warning_level=1'])

cc = meson.get_compiler('c')
debug = get_option('buildtype') == 'debug'
deps = []
if debug
  sanitize = '-fsanitize=address,leak'
  if not cc.links('int main(void) { return 0; }', args: sanitize, name: 'ASan + LSan runtime')
    error('Debug builds require ASan and LSan. Use a toolchain with both runtimes or select a non-debug build type.')
  endif
  deps += declare_dependency(compile_args: [sanitize, '-fno-omit-frame-pointer'],
                             link_args: [sanitize])
endif

add_project_arguments(
  ['-D_GNU_SOURCE'] + cc.get_supported_arguments([
    '-ffunction-sections',
    '-fdata-sections',
  ]),
  language: 'c',
)
add_project_link_arguments(
  cc.get_supported_link_arguments([
    '-Wl,--gc-sections',
    '-Wl,--as-needed',
  ]),
  language: 'c',
)
deps += [
  declare_dependency(include_directories: include_directories('src', 'include')),
  dependency('libnl-tiny'),
  dependency('libbpf', version: '>=1.5', static: get_option('static_libbpf')),
  cc.find_library('ubox'), cc.find_library('ubus'), cc.find_library('uci'),
]
core = static_library('control',
  'src/config/config.c', 'src/config/ubus.c',
  'src/bridge/device.c', 'src/bridge/fdb.c', 'src/bridge/flow.c',
  'src/net/netlink.c', 'src/net/hooks.c', 'src/net/bpf.c', 'src/net/offload.c',
  dependencies: deps)
executable('bridger-ng', 'src/main.c', dependencies: deps, link_with: core,
  install: true, install_dir: get_option('sbindir'))

# Compile against exported Linux UAPI, not the kernel's private C headers.
# libbpf helpers use GNU asm even in C23 mode. Keep BTF for the map ABI.
clang = find_program(get_option('bpf_clang'), native: true)
bpf_target = host_machine.endian() == 'little' ? 'bpfel' : 'bpfeb'
bpf_args = ['-target', bpf_target, '-mcpu=v3', '-std=c23', '-fgnu-keywords',
            '-O2', '-g', '-Wall', '-fno-stack-protector',
            '-I' + (meson.current_source_dir() / 'include')]
if get_option('bpf_includes').length() != 0
  bpf_args += ['-nostdinc']
  foreach path : get_option('bpf_includes')
    bpf_args += ['-isystem', path]
  endforeach
endif
custom_target('bridger-ng-bpf', input: 'bpf/forward.c', output: 'bridger-ng-bpf.o',
  depfile: 'bridger-ng-bpf.d',
  command: [clang, bpf_args, '-MMD', '-MF', '@DEPFILE@', '-c', '@INPUT@', '-o', '@OUTPUT@'],
  install: true, install_dir: '/lib/bpf')
