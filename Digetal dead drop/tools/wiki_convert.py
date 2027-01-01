#!/usr/bin/env python3
"""Pocket Wiki converter (PC side).

Converts article collections into the Cardputer's Pocket Wiki format:
<out>/<collection>/... files plus an index.tsv (tab-separated, same format
the device uses), optionally packed as a STORED zip the device can unpack
without zlib (the ESP32 Arduino SDK here has no zlib).

Modes:
  folder <input_dir> <collection> [--out DIR] [--zip FILE] [--images]
  wiki   <title> [<title>...] --collection NAME [--lang de] [--out DIR] [--zip FILE]
  zim    <file.zim> <collection> [--out DIR] [--zip FILE] [--images] [--limit N]
"""
import argparse
import html as html_mod
import json
import mmap
import os
import re
import shutil
import struct
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from html.parser import HTMLParser

ARTICLE_EXTS = {".md", ".markdown", ".html", ".htm", ".txt"}
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg"}


def sanitize_rel(rel):
    rel = rel.replace("\\", "/")
    parts = []
    for p in rel.split("/"):
        if p in ("", "."):
            continue
        if p == "..":
            parts.append("_")
            continue
        parts.append(re.sub(r"[^A-Za-z0-9._\- ]", "_", p))
    return "/".join(parts)


def extract_title(path, data=None):
    ext = os.path.splitext(path)[1].lower()
    if data is None:
        try:
            with open(path, "rb") as f:
                data = f.read(65536)
        except OSError:
            return os.path.splitext(os.path.basename(path))[0]
    text = data.decode("utf-8", "replace")
    if ext in (".md", ".markdown"):
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("# "):
                return s[2:].strip()[:80]
    if ext in (".html", ".htm"):
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        if m:
            t = html_mod.unescape(m.group(1)).strip()
            if t:
                return t[:80]
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s[:80]
    return os.path.splitext(os.path.basename(path))[0]


class IndexWriter:
    def __init__(self, out_dir, collection):
        self.collection = collection
        self.lines = []

    def add(self, rel, title, category="", tags="", desc=""):
        now = int(time.time())
        size = 0
        self.lines.append((rel, title, category, tags, desc, size, now))

    def fill_sizes(self, collection_dir):
        out = []
        for rel, title, category, tags, desc, _sz, now in self.lines:
            p = os.path.join(collection_dir, rel)
            size = os.path.getsize(p) if os.path.exists(p) else 0
            out.append((rel, title, category, tags, desc, size, now))
        self.lines = out

    def write(self, out_dir):
        path = os.path.join(out_dir, "index.tsv")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for rel, title, category, tags, desc, size, now in self.lines:
                aid = f"{self.collection}/{rel}"
                row = [aid, self.collection, title, desc, category, tags, aid, str(size), str(now), str(now)]
                f.write("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in row) + "\n")
        return path


def make_zip(collection_dir, collection, zip_path):
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_STORED) as z:
        for root, _dirs, files in os.walk(collection_dir):
            for fn in sorted(files):
                full = os.path.join(root, fn)
                arc = os.path.relpath(full, collection_dir)
                z.write(full, arc)
    return zip_path


def mode_folder(args):
    src = args.input_dir
    out_col = os.path.join(args.out, args.collection)
    os.makedirs(out_col, exist_ok=True)
    idx = IndexWriter(args.out, args.collection)
    count = 0
    for root, _dirs, files in os.walk(src):
        for fn in sorted(files):
            ext = os.path.splitext(fn)[1].lower()
            full = os.path.join(root, fn)
            rel = sanitize_rel(os.path.relpath(full, src))
            if ext in ARTICLE_EXTS:
                dest = os.path.join(out_col, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copyfile(full, dest)
                category = args.category or (rel.split("/")[0] if "/" in rel else "")
                idx.add(rel, extract_title(full), category, args.tags)
                count += 1
            elif ext in IMAGE_EXTS and args.images:
                dest = os.path.join(out_col, "images", rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.copyfile(full, dest)
    idx.fill_sizes(out_col)
    idx.write(args.out)
    if args.zip:
        make_zip(out_col, args.collection, args.zip)
    print(f"folder: {count} articles -> {out_col}" + (f" + {args.zip}" if args.zip else ""))
    return 0


def mode_wiki(args):
    out_col = os.path.join(args.out, args.collection)
    os.makedirs(out_col, exist_ok=True)
    idx = IndexWriter(args.out, args.collection)
    ua = {"User-Agent": "PocketWikiConverter/1.0 (offline tool)"}
    count = 0
    for title in args.titles:
        params = {
            "action": "query", "prop": "extracts", "explaintext": "1",
            "format": "json", "formatversion": "2", "titles": title,
        }
        url = f"https://{args.lang}.wikipedia.org/w/api.php?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers=ua)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                data = json.load(r)
        except Exception as e:  # noqa: BLE001
            print(f"wiki: FAILED {title}: {e}", file=sys.stderr)
            continue
        pages = data.get("query", {}).get("pages", [])
        if not pages or pages[0].get("missing"):
            print(f"wiki: not found: {title}", file=sys.stderr)
            continue
        page = pages[0]
        name = sanitize_rel((page.get("title") or title).replace(" ", "_")) + ".txt"
        text = page.get("extract") or ""
        dest = os.path.join(out_col, name)
        with open(dest, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        idx.add(name, (page.get("title") or title)[:80], args.category, args.tags, f"Wikipedia ({args.lang})")
        count += 1
        print(f"wiki: {page.get('title')} -> {name} ({len(text)} chars)")
    idx.fill_sizes(out_col)
    idx.write(args.out)
    if args.zip:
        make_zip(out_col, args.collection, args.zip)
    print(f"wiki: {count} articles -> {out_col}")
    return 0


class ZimReader:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        if len(self.mm) < 80:
            raise ValueError("file too small")
        magic, major, _minor = struct.unpack_from("<IHH", self.mm, 0)
        if magic != 0x044D495A:
            raise ValueError(f"bad magic {magic:#x} (not a ZIM file?)")
        if major not in (5, 6):
            raise ValueError(f"unsupported ZIM major version {major}")
        self.major = major
        self.entry_count, self.cluster_count = struct.unpack_from("<II", self.mm, 24)
        self.path_ptr_pos, _title_ptr, self.cluster_ptr_pos, self.mime_pos = struct.unpack_from(
            "<QQQQ", self.mm, 32
        )
        self.checksum_pos = struct.unpack_from("<Q", self.mm, 72)[0]
        self._cluster_cache = {}
        self._read_mimes()

    def _read_mimes(self):
        self.mimes = []
        pos = self.mime_pos
        end = min(self.path_ptr_pos, len(self.mm))
        while pos < end:
            z = self.mm.find(b"\x00", pos, end)
            if z < 0:
                break
            s = self.mm[pos:z].decode("utf-8", "replace")
            if not s:
                break
            self.mimes.append(s)
            pos = z + 1

    def entry_offset(self, idx):
        return struct.unpack_from("<I", self.mm, self.path_ptr_pos + idx * 4)[0]

    def read_cstr(self, pos):
        z = self.mm.find(b"\x00", pos)
        if z < 0:
            raise ValueError("unterminated string in dirent")
        return self.mm[pos:z].decode("utf-8", "replace"), z + 1

    def dirent(self, idx):
        off = self.entry_offset(idx)
        mime, extra_len, ns, _ver = struct.unpack_from("<HBcI", self.mm, off)
        p = off + struct.calcsize("<HBcI")
        if mime == 0xFFFF:  # redirect
            (target,) = struct.unpack_from("<I", self.mm, p)
            p += 4
            path, p = self.read_cstr(p)
            _title, _p = self.read_cstr(p)
            return {"redirect": target, "ns": ns.decode(), "path": path}
        if mime in (0xFFFE, 0xFFFD):  # linktarget / deleted
            path, p = self.read_cstr(p)
            _title, _p = self.read_cstr(p)
            return {"skip": True, "ns": ns.decode(), "path": path}
        cluster, blob = struct.unpack_from("<II", self.mm, p)
        p += 8
        path, p = self.read_cstr(p)
        title, _p = self.read_cstr(p)
        return {
            "mime": self.mimes[mime] if mime < len(self.mimes) else "",
            "ns": ns.decode(), "path": path,
            "title": title or path, "cluster": cluster, "blob": blob,
        }

    def cluster_offsets(self, cidx):
        off = struct.unpack_from("<Q", self.mm, self.cluster_ptr_pos + cidx * 8)[0]
        info = self.mm[off]
        comp = info & 0x0F
        extended = bool(info & 0x10)
        if cidx + 1 < self.cluster_count:
            nxt = struct.unpack_from("<Q", self.mm, self.cluster_ptr_pos + (cidx + 1) * 8)[0]
        else:
            nxt = self.checksum_pos
        raw = self.mm[off + 1:nxt]
        if comp in (0, 1):
            data = bytes(raw)
        elif comp == 4:
            import lzma
            data = lzma.decompress(bytes(raw), format=lzma.FORMAT_XZ)
        elif comp == 5:
            try:
                import zstandard
            except ImportError:
                raise RuntimeError(
                    "ZIM uses zstd clusters: install with `pip install zstandard`"
                )
            data = zstandard.ZstdDecompressor().decompress(bytes(raw), max_output_size=64 * 1024 * 1024)
        else:
            raise RuntimeError(f"unsupported cluster compression {comp}")
        fmt = "<Q" if extended else "<I"
        osz = 8 if extended else 4
        (first,) = struct.unpack_from(fmt, data, 0)
        n_off = first // osz
        offs = [struct.unpack_from(fmt, data, i * osz)[0] for i in range(n_off)]
        return data, offs

    def blob(self, entry):
        cidx, bidx = entry["cluster"], entry["blob"]
        if cidx not in self._cluster_cache:
            if len(self._cluster_cache) > 2:
                self._cluster_cache.clear()
            self._cluster_cache[cidx] = self.cluster_offsets(cidx)
        data, offs = self._cluster_cache[cidx]
        return data[offs[bidx]:offs[bidx + 1]]


def mode_zim(args):
    out_col = os.path.join(args.out, args.collection)
    os.makedirs(out_col, exist_ok=True)
    idx = IndexWriter(args.out, args.collection)
    zim = ZimReader(args.file)
    count = 0
    written = 0
    for i in range(zim.entry_count):
        if args.limit and written >= args.limit:
            break
        try:
            e = zim.dirent(i)
        except Exception as ex:  # noqa: BLE001
            print(f"zim: bad dirent {i}: {ex}", file=sys.stderr)
            continue
        if e.get("skip"):
            continue
        if "redirect" in e:
            try:
                e = zim.dirent(e["redirect"])
            except Exception:
                continue
            if e.get("skip") or "redirect" in e:
                continue
        if e.get("ns") != "C":
            continue
        mime = e.get("mime", "")
        path = e.get("path", "")
        is_text = mime.startswith("text/") or mime == "application/xhtml+xml"
        is_image = mime.startswith("image/")
        if not (is_text or (is_image and args.images)):
            continue
        rel = sanitize_rel(path)
        if not rel:
            continue
        try:
            data = zim.blob(e)
        except Exception as ex:  # noqa: BLE001
            print(f"zim: cannot decompress {path}: {ex}", file=sys.stderr)
            continue
        dest = os.path.join(out_col, rel)
        os.makedirs(os.path.dirname(dest) or out_col, exist_ok=True)
        with open(dest, "wb") as f:
            f.write(data)
        if is_text:
            title = e.get("title") or path
            idx.add(rel, title[:80], args.category, args.tags, "ZIM")
            count += 1
        written += 1
    idx.fill_sizes(out_col)
    idx.write(args.out)
    if args.zip:
        make_zip(out_col, args.collection, args.zip)
    print(f"zim: {count} articles -> {out_col}" + (f" + {args.zip}" if args.zip else ""))
    return 0


def main():
    ap = argparse.ArgumentParser(description="Pocket Wiki converter (PC side)")
    sub = ap.add_subparsers(dest="mode", required=True)

    p = sub.add_parser("folder")
    p.add_argument("input_dir")
    p.add_argument("collection")
    p.add_argument("--out", default="wiki_out")
    p.add_argument("--zip", default="")
    p.add_argument("--images", action="store_true")
    p.add_argument("--category", default="")
    p.add_argument("--tags", default="")
    p.set_defaults(func=mode_folder)

    p = sub.add_parser("wiki")
    p.add_argument("titles", nargs="+")
    p.add_argument("--collection", required=True)
    p.add_argument("--lang", default="en")
    p.add_argument("--out", default="wiki_out")
    p.add_argument("--zip", default="")
    p.add_argument("--category", default="")
    p.add_argument("--tags", default="")
    p.set_defaults(func=mode_wiki)

    p = sub.add_parser("zim")
    p.add_argument("file")
    p.add_argument("collection")
    p.add_argument("--out", default="wiki_out")
    p.add_argument("--zip", default="")
    p.add_argument("--images", action="store_true")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--category", default="")
    p.add_argument("--tags", default="")
    p.set_defaults(func=mode_zim)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
