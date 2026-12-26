#!/usr/bin/env python3
"""Self-contained dyld shared cache slot census.

Usage: slotcensus.py <cache_dir_with_dyld_shared_cache_arm64e> <out.json> [--chip X --model Y --build Z]

Parses per-subcache headers for the mapping table, the main-cache image array,
then resolves symbols for libsystem_kernel / libsystem_c from their own
LC_SYMTAB, builds a target->symbol map, and scans every non-RX mapping for
chained-fixup qwords (auth rebase and plain rebase) whose target is one of the
wanted symbols. Also scans for a list of raw target addresses (e.g. the pivot).
"""
import sys, os, json, struct

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2

WANT_IMAGES = (
    '/usr/lib/system/libsystem_kernel.dylib',
    '/usr/lib/system/libsystem_c.dylib',
    '/usr/lib/system/libsystem_containermanager.dylib',
)
WANT_SYMS = set("""
_stat64 _lstat64 _fstat64 _stat _lstat _fstat _stat64$NOCANCEL _fstat64$NOCANCEL
_read _pread _readv _preadv _fcntl _fcntl$NOCANCEL _ftruncate _write _writev
_open _openat _open$NOCANCEL _openat$NOCANCEL _open_dprotected_np _openat_dprotected_np
_mkstemp _mkstemp_dprotected_np _mkdtemp _close _dup _dup2 _dup3 _lseek _ioctl _pipe _pipe2
_getuid _getgid _geteuid _getegid _getpid _getppid _getentropy _getcwd _confstr _issetugid
_sysctl _sysctlbyname _mmap _mprotect _munmap _socket _connect _bind _listen _accept
_posix_spawn _fork _execve _kill _raise _abort _exit _setuid _seteuid _setgid _setegid
_task_info _task_self_trap _mach_msg _mach_msg2_trap _thread_switch _mach_vm_allocate
_mach_vm_protect _mach_vm_deallocate _pthread_create _proc_pidinfo _proc_pidpath _csops
_kcmp _ptrace _gettimeofday _arc4random_buf _getrlimit _setrlimit _dlopen _dlsym
_readlink _unlink _rename _renamex_np _mkdir _mkdirat _chmod _chown _fchmod _fchown
_access _faccessat _fdopendir _readdir _opendir _dirfd _umask _symlink _link _rmdir
_fstat _stat _lstat _fstatat _statfs _fstatfs _fsync _ftruncate _pread _readv
""".split())
RAW_TARGETS = set()

class Cache:
    def __init__(self, d):
        self.d = d
        self.files = []
        for fn in sorted(os.listdir(d)):
            if fn.startswith('dyld_shared_cache_arm64e') and not fn.endswith('.map') and not fn.endswith('.symbols'):
                self.files.append(fn)
        self.seg = []      # (addr, size, fileoff, file, maxprot, initprot)
        self.images = []   # (addr, path)
        self.handles = {}
        for fn in self.files:
            b = open(os.path.join(d, fn), 'rb').read(0x2000)
            if not b.startswith(b'dyld_v1'):
                continue
            mo, mc = struct.unpack_from('<II', b, 0x10)
            for i in range(mc):
                a, sz, fo, mp, ip = struct.unpack_from('<QQQII', b, mo + 32 * i)
                if sz:
                    self.seg.append((a, sz, fo, fn, mp, ip))
            io, ic = struct.unpack_from('<II', b, 0x1C0) if len(b) > 0x1C8 else (0,0)
            if ic and not self.images:
                self.images = self._read_images(fn, io, ic)
        self.seg.sort()

    def _fh(self, fn):
        f = self.handles.get(fn)
        if f is None:
            f = open(os.path.join(self.d, fn), 'rb')
            self.handles[fn] = f
        return f

    def _read_images(self, fn, off, count):
        b = open(os.path.join(self.d, fn), 'rb').read()
        out = []
        for i in range(count):
            a, _mt, _ino, po, _pad = struct.unpack_from('<QQQII', b, off + 32 * i)
            p = b[po:b.index(b'\0', po)].decode('utf-8', 'replace')
            out.append((a, p))
        return out

    def region(self, a):
        for s in self.seg:
            if s[0] <= a < s[0] + s[1]:
                return s
        return None

    def rd(self, a, n):
        r = self.region(a)
        if not r or a + n > r[0] + r[1]:
            return None
        f = self._fh(r[3])
        f.seek(r[2] + (a - r[0]))
        return f.read(n)

    def macho_info(self, addr):
        h = self.rd(addr, 0x20)
        if not h:
            return None, {}, None
        ncmds, sizeofcmds = struct.unpack_from('<II', h, 16)
        body = self.rd(addr + 0x20, sizeofcmds)
        if body is None:
            return None, {}, None
        off = 0
        segs = {}
        symtab = None
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', body, off)
            if cmd == LC_SEGMENT_64:
                name = body[off + 8:off + 24].split(b'\0')[0].decode('latin1')
                vmaddr, vmsize = struct.unpack_from('<QQ', body, off + 24)
                segs[name] = (vmaddr, vmsize)
            elif cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', body, off + 8)
                symtab = (symoff, nsyms, stroff, strsize, addr)
            off += cmdsize
        return addr, segs, symtab

    def syms_for_image(self, path, want=None):
        """Resolve symbol names in the image at `path` from its own LC_SYMTAB.

        The symtab file offsets are relative to the subcache file that holds
        LINKEDIT; detect it by requiring a printable string table there.
        """
        addr = None
        for a, p in self.images:
            if p == path:
                addr = a
                break
        if addr is None:
            return {}, None
        _, segs, symtab = self.macho_info(addr)
        if not symtab:
            return {}, segs
        symoff, nsyms, stroff, strsize, _ = symtab
        best = None
        for fn in self.files:
            fp = os.path.join(self.d, fn)
            sz = os.path.getsize(fp)
            if symoff + 16 * nsyms > sz or stroff + 8 > sz:
                continue
            f = self._fh(fn)
            f.seek(stroff)
            head = f.read(64)
            printable = sum(1 for c in head if 32 <= c < 127 or c == 0)
            if printable >= len(head) - 1:
                best = fn
                break
        if best is None:
            return {}, segs
        f = self._fh(best)
        f.seek(symoff)
        raw = f.read(16 * nsyms)
        f.seek(stroff)
        strtab = f.read(strsize)
        out = {}
        for k in range(nsyms):
            strx, typ, sect, desc, val = struct.unpack_from('<IBBHQ', raw, 16 * k)
            if val == 0 or strx >= len(strtab):
                continue
            nm = strtab[strx:strtab.index(b'\0', strx)].decode('latin1')
            if want is None or nm in want:
                out.setdefault(nm, []).append((val, typ, best))
        return out, segs

    def owner(self, a):
        """Which image/segment contains virtual address a."""
        for addr, path in self.images:
            pass
        return None


def build_owners(c):
    owners = []
    for addr, path in c.images:
        _, segs, _ = c.macho_info(addr)
        for name, (vm, vs) in (segs or {}).items():
            if vs:
                owners.append((vm, vm + vs, path, name))
    owners.sort()
    return owners


def owner_of(owners, a):
    for s, e, p, n in owners:
        if s <= a < e:
            return p, n
    return None, None


def main():
    d = sys.argv[1]
    out = sys.argv[2]
    meta = {}
    args = sys.argv[3:]
    for i in range(0, len(args) - 1, 2):
        meta[args[i].lstrip('-')] = args[i + 1]
    c = Cache(d)
    print('files', len(c.files), 'segs', len(c.seg), 'images', len(c.images), file=sys.stderr)

    targets = {}   # target vaddr -> symbol name
    piv_img = meta.pop('pivot-image', None)
    piv_off = meta.pop('pivot-offset', None)
    images_out = {}
    for want_path in WANT_IMAGES:
        syms, segs = c.syms_for_image(want_path, None)
        images_out[want_path] = {
            'segs': {k: [hex(v[0]), hex(v[1])] for k, v in (segs or {}).items()},
            'nsyms': len(syms),
        }
        for nm, lst in syms.items():
            if nm in WANT_SYMS:
                for val, _t, _src in lst:
                    targets[val] = nm
    if piv_img and piv_off:
        base = None
        for a, pth in c.images:
            if pth == piv_img:
                base = a
                break
        if base is not None:
            targets[base + int(piv_off, 0)] = 'PIVOT'
            print('pivot target', hex(base + int(piv_off, 0)), 'base', hex(base), file=sys.stderr)
    print('targets', len(targets), file=sys.stderr)

    owners = build_owners(c)

    # scan
    auth_low = {}
    plain = {}
    for t, nm in targets.items():
        if 0x180000000 <= t < 0x300000000:
            auth_low[t - 0x180000000] = nm
        plain[t & 0x7FFFFFFFFFFF] = nm

    hits = []
    for a, sz, fo, fn, mp, ip in c.seg:
        if ip & 4:      # executable
            continue
        f = c._fh(fn)
        f.seek(fo)
        data = f.read(sz)
        base = a
        # auth rebase: bit63=1 bit62=0 ; plain: bit63=0 bit62=0
        for idx in range(0, len(data) - 7, 8):
            q = struct.unpack_from('<Q', data, idx)[0]
            b63 = q >> 63
            b62 = (q >> 62) & 1
            if b63:
                if b62:
                    continue
                t = 0x180000000 + (q & 0xFFFFFFFF)
                nm = auth_low.get(q & 0xFFFFFFFF)
                if nm is None:
                    continue
                kind = 'auth'
                key = (q >> 49) & 3
                ad = (q >> 48) & 1
                div = (q >> 32) & 0xFFFF
            else:
                if b62:
                    continue
                t = (q & 0x7FFFFFFFFFFF) | (((q >> 43) & 0xFF) << 56)
                nm = plain.get(t & 0x7FFFFFFFFFFF)
                if nm is None:
                    continue
                kind = 'plain'
                key = (q >> 49) & 3
                ad = (q >> 48) & 1
                div = (q >> 32) & 0xFFFF
            slot = base + idx
            oimg, oseg = owner_of(owners, slot)
            hits.append(dict(sym=nm, target=t, slot=slot, q=q, kind=kind, key=key,
                             addrdiv=ad, div=div, file=fn, maxprot=mp, initprot=ip,
                             owner=oimg, owner_seg=oseg))
    # raw targets (pivot)
    for a, sz, fo, fn, mp, ip in c.seg:
        if ip & 4:
            continue
        f = c._fh(fn)
        f.seek(fo)
        data = f.read(sz)
        for t in RAW_TARGETS:
            needle = None
            # auth form
            if 0x180000000 <= t < 0x300000000:
                needle = struct.pack('<Q', 0x8000000000000000 | (t - 0x180000000))
            pat = needle
            if not pat:
                continue
            st = 0
            while True:
                k = data.find(pat, st)
                if k < 0:
                    break
                slot = a + k
                oimg, oseg = owner_of(owners, slot)
                hits.append(dict(sym='RAW', target=t, slot=slot,
                                 q=struct.unpack('<Q', pat)[0], kind='auth', key=0,
                                 addrdiv=0, div=0, file=fn, maxprot=mp, initprot=ip,
                                 owner=oimg, owner_seg=oseg))
                st = k + 1

    doc = dict(meta=meta, cache=d, files=c.files,
               mappings=[[hex(x[0]), hex(x[1]), hex(x[2]), x[3], x[4], x[5]] for x in c.seg],
               images=images_out, symaddrs={hex(k): v for k, v in sorted(targets.items())},
               hits=hits)
    json.dump(doc, open(out, 'w'), indent=1)
    print('hits', len(hits), '->', out, file=sys.stderr)

if __name__ == '__main__':
    main()
