# artifact-parse

From-scratch parsers for Windows forensic artifacts, plus a timeline builder. Pure Python 3.11+, standard library only: no python-registry, no libyal bindings, no third-party runtime dependencies.

| Command | Format | Versions |
| --- | --- | --- |
| `regf` | Registry hive | regf 1.3 to 1.6 |
| `prefetch` | Prefetch (SCCA) | 17 (XP), 23 (Vista/7), 26 (8.1), 30 (10/11), MAM Xpress Huffman compressed |
| `lnk` | Shell link (.lnk) | MS-SHLLINK |
| `history` | Browser history (SQLite) | Chromium `urls`/`visits`, Firefox `moz_places`/`moz_historyvisits` |
| `timeline` | All of the above | merged, sorted CSV + JSONL + HTML |

Every binary parser takes `bytes`, bounds-checks each read, and raises one typed `ParseError` for anything malformed. It never leaks `IndexError`, `struct.error` or a hang. Visited cell and list offsets are tracked so a crafted loop in a hive cannot recurse forever.

## Install and usage

```
pip install .
artifact-parse regf NTUSER.DAT
artifact-parse prefetch NOTEPAD.EXE-1A2B3C4D.pf --json
artifact-parse lnk "report.docx.lnk"
artifact-parse history History places.sqlite --json
artifact-parse timeline evidence/ -o timeline_out
```

`python -m artifact_parse ...` works without installing. Each parser command accepts several paths; `--json` prints machine-readable output. Exit status is 1 if any file failed to parse. `timeline` walks directories, detects each file's format by its magic bytes, and writes `timeline.csv`, `timeline.jsonl` and `timeline.html` into the output folder. Files it cannot parse are listed as skipped and do not stop the run.

From Python:

```python
from artifact_parse.regf import parse_regf
hive = parse_regf(open("NTUSER.DAT", "rb").read())
print(hive.dirty, [k.path for k in hive.keys][:5])
```

## What each parser covers

### Registry hive (regf)

Covers:
- Base block: sequence numbers, last-written time, version, embedded file name, header checksum (XOR of the first 127 dwords).
- Hive bins: walks every `hbin` header and validates its size.
- Cells: `nk` (keys, ASCII or UTF-16 names, class names, last-written FILETIME), `vk` (values, resident data of 4 bytes or less), `lf`, `lh`, `li` and `ri` subkey lists (`ri` nesting is depth-limited), `sk` (owner SID from the self-relative security descriptor), `db` big data records for values over 16,344 bytes.
- Value types: REG_SZ, REG_EXPAND_SZ, REG_LINK, REG_MULTI_SZ, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD, REG_BINARY. Other types come back as raw bytes (hex in JSON).
- Dirty hives: if the primary and secondary sequence numbers differ, `dirty` is true and a warning says the transaction logs were not replayed.

Does not cover: transaction log (`.LOG1`/`.LOG2`) replay, deleted-key or free-cell carving, full DACL/SACL decoding, volatile subkeys.

```mermaid
flowchart TD
    BB["Base block (4096 bytes)<br/>regf, seq1/seq2, root cell offset, checksum"] --> HB["hbin (n x 4096)<br/>header 32 bytes, then cells"]
    HB --> NK["nk key cell<br/>name, last written, counts"]
    NK -->|subkey list offset| L{"lf / lh / li<br/>or ri index of lists"}
    L -->|offsets| NK2["child nk cells"]
    NK -->|value list offset| VL["value list<br/>u32 offsets"]
    VL --> VK["vk value cell<br/>name, type, size"]
    VK -->|size 4 or less| RES["data stored inside vk"]
    VK -->|size up to 16344| DC["data cell"]
    VK -->|larger, v1.4+| DB["db big data<br/>segment list"] --> SEG["segment cells (16344 bytes each)"]
    NK -->|security offset| SK["sk cell<br/>security descriptor, owner SID"]
    NK -->|class name offset| CL["class name cell"]
```

Each cell starts with a signed 32-bit size (negative means allocated). Every offset is relative to the first hbin at file offset 4096.

### Prefetch

Covers:
- SCCA header: version, executable name, prefetch hash.
- File information block per version: last run times (1 on v17/v23, up to 8 on v26/v30), run count, including both version 30 variants (the 220-byte block, and the 212-byte block with the run count at offset 200).
- Filename strings (every file the program loaded) and the metrics entry count.
- Volume information: device path, serial number, creation time, directory strings.
- `MAM\x04` compressed files (Windows 10/11): a from-scratch LZXPRESS Huffman decompressor written from [MS-XCA] section 2.2, with or without the CRC flag (`MAM\x84`). The CRC is not verified.

Does not cover: trace chains, per-file metrics details (start time, duration, NTFS file reference), the v31 layout, other MAM algorithms (plain LZXPRESS or LZNT1 report "compressed, unsupported").

### LNK (MS-SHLLINK)

Covers:
- ShellLinkHeader: flags, file attributes, the target's creation, access and write FILETIMEs, file size, show command.
- LinkTargetIDList with basic shell item parsing: root folder (known GUIDs named), volume, file entry (short name, size, DOS modified time, attributes, long name from the `0xBEEF0004` extension block versions 3, 7, 8, 9+). The items are joined into a path.
- LinkInfo: VolumeID (drive type, serial, label) and local base path, CommonNetworkRelativeLink (share name, device name), the common path suffix, and the Unicode offsets when the header is 0x24 bytes.
- StringData: name, relative path, working directory, arguments, icon location (ANSI or Unicode).
- ExtraData: TrackerDataBlock (machine ID, volume and file droids, birth droids; for a v1 UUID, the MAC address and timestamp), KnownFolderDataBlock, EnvironmentVariablesDataBlock. Other blocks are listed by signature and size.

Does not cover: property store blocks (`0xA0000009`) contents, Darwin, shim and icon-environment block contents, non-file shell items (control panel, URI, MTP), jump lists.

### Browser history

Covers Chromium (`urls` joined with `visits`, WebKit time = microseconds since 1601) and Firefox (`moz_places` joined with `moz_historyvisits`, PRTime = microseconds since 1970). Transition and visit types are named. `parse_history_file` opens the database through a read-only SQLite URI (`file:...?mode=ro`) with `PRAGMA query_only`, so the evidence is never written. `parse_history(bytes)` loads a copy in memory with `sqlite3.deserialize`.

Does not cover: downloads, cookies, form data, favicons, Safari or legacy IE, WAL files that were never checkpointed (copy `-wal` alongside the database first).

## Example timeline output

From the synthetic test set (hive, compressed v30 Prefetch, LNK, Chromium and Firefox history). 37 events in total, an excerpt:

```
timestamp_utc,source,artifact,event_type,detail
2025-06-01T08:00:00.000000Z,NOTEPAD.EXE-1A2B3C4D.pf,prefetch,volume_created,\VOLUME{01d9a1b2c3d4e5f6-1234abcd} serial 1234ABCD
2026-01-15T09:00:00.000000Z,report.docx.lnk,lnk,target_created,C:\Users\alice\Documents\report.docx
2026-02-14T12:00:00.000000Z,NTUSER.DAT,regf,key_last_written,ROOT\Software\Alice (9 values)
2026-02-28T10:00:00.000000Z,History,history:chromium,url_visit,https://example.com/ | Example Domain (typed)
2026-02-28T16:20:00.000000Z,report.docx.lnk,lnk,target_modified,C:\Users\alice\Documents\report.docx
2026-03-01T09:30:00.000000Z,NTUSER.DAT,regf,key_last_written,ROOT\Software\Microsoft\Windows\CurrentVersion\Run (1 values)
2026-03-01T22:15:00.000000Z,NOTEPAD.EXE-1A2B3C4D.pf,prefetch,executed,"NOTEPAD.EXE (run time #1, newest first; run count 17)"
2026-03-02T10:00:05.000000Z,NTUSER.DAT,regf,hive_written,hive header written (dirty)
```

The JSONL file has the same five columns. `timeline.html` is a single self-contained page: frosted-glass panels over a painted backdrop, count tiles per artifact, pill filters per artifact type, a text filter, and automatic light and dark themes.

## Tests and fuzzing

All test inputs are synthetic and generated at test time; no fixtures are committed. The builders in `tests/builders/` write each format byte by byte from the specs with known contents (fake user `alice`, `example.com` URLs), so the tests compare parsed output to the truth:

- `regf_builder.py`: base block with checksum, multiple hbins, `nk`/`vk`/`lf`/`lh`/`li`/`ri`/`sk`/`db` cells, a UTF-16 key name, all listed value types, a 20 KB big-data value, a dirty variant.
- `prefetch_builder.py`: SCCA versions 17, 23, 26, 30 (both variants), plus MAM wrapping.
- `xpress_encoder.py`: a small LZXPRESS Huffman compressor (greedy LZ77, length-limited canonical Huffman per 64 KiB block). It lays out the bit stream by simulating the decoder's 16-bit read-ahead, so the long match-length bytes land where a spec decoder reads them. Round trips cover literal-only, short, 1-byte and 3-byte length encodings, and multi-block inputs.
- `lnk_builder.py`: local and network links with an ID list, LinkInfo, StringData and the three ExtraData blocks.
- `history_builder.py`: Chromium and Firefox databases.

Run:

```
pip install pytest ruff
python -m pytest -q
python -m ruff check .
```

`tests/test_fuzz.py` mutates each sample with random byte overwrites (1 to 8 bytes), truncations, or both, using a fixed seed, and asserts the parser either succeeds or raises `ParseError`. Results (seed 20261204):

| Target | Iterations | Parsed | ParseError | Other exception |
| --- | ---: | ---: | ---: | ---: |
| regf | 500 | 293 | 207 | 0 |
| prefetch v17 | 500 | 257 | 243 | 0 |
| prefetch v26 | 500 | 265 | 235 | 0 |
| prefetch v30 MAM | 500 | 1 | 499 | 0 |
| lnk local | 500 | 224 | 276 | 0 |
| lnk network | 500 | 246 | 254 | 0 |
| history (Chromium) | 100 | 63 | 37 | 0 |
| **Total** | **3,100** | | | **0** |

Compressed Prefetch almost always fails after a flip, as expected: one wrong bit desynchronises the Huffman stream, and the decoder reports it instead of producing garbage. The whole suite runs in about a second.

## Limits

- Transaction logs are not replayed; a dirty hive is parsed as it is on disk and flagged.
- No carving of deleted or unallocated data in any format.
- Timestamps are reported in UTC as stored. DOS times inside shell items are local time with no zone and are labelled `modified_local`.
- Prefetch decompression is pure Python. It is fine for Prefetch-sized inputs (tens to hundreds of KB) and refuses outputs over 16 MiB.
- The synthetic files follow the specs but are not copies of files made by Windows. Real-world quirks that the specs do not describe may still need fixes.
- Read-only use: no parser writes to its input. The history reader needs the SQLite file on a path it can open.

## Spec references

- Microsoft Open Specifications: [MS-SHLLINK] Shell Link (.LNK) Binary File Format; [MS-XCA] Xpress Compression Algorithm (LZXPRESS Huffman, section 2.2); [MS-DTYP] for FILETIME and SID layouts.
- libyal format documentation, used as a reference only (no code or bindings): libregf "Windows NT Registry File (REGF) format", libscca "Windows Prefetch File (PF) format", liblnk "Windows Shortcut File (LNK) format", libfwsi "Windows Shell Item format".
- Chromium `history` and Firefox Places database schemas.

## Used by

- [persist-hunt](https://github.com/chasebuilds/persist-hunt): Windows persistence auditor that reads hives and LNK files through these parsers.

## Related projects

- [win-evtx-lite](https://github.com/chasebuilds/win-evtx-lite): Windows event log triage from exported XML/JSON

## License

MIT, see [LICENSE](LICENSE).
