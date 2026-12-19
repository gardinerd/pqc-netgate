<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# Contributing to pqc-netgate

## Before you start

The project builds with Go 1.26 or later. There is no other toolchain
requirement, and the only external dependency is a C compiler for the race
detector on the platforms that need one.

```bash
./build_test.sh              # every gate
./build_test.sh --gate 03    # one gate
./build_test.sh --list-gates # what the gates are
```

On Windows, `.\build_test.ps1` runs the same gates.

The switches below change how the suite runs. Each has a short spelling with a
capital letter, so `-Asan` is `--asan`.

| Switch | What it does |
| --- | --- |
| `--asan` | The address sanitizer. Go can build its own runtime with it, and the build also turns on the pointer checks that catch a misused unsafe pointer |
| `--ubsan` | Undefined behaviour. Go has no sanitizer for it, so this is the vet analyzers that stand in for one, together with the runtime's own checks |
| `--tsan` | Thread sanitizer. The race detector is Go's data race detector, so this runs the whole suite under it |
| `--fault` | The fault suite over the whole tree, not only the packages |
| `--profile` | The profiling gate: the CPU, heap and trace profiles, and the run under a hard memory limit |
| `--fuzz` | The fuzz gate on its own |
| `--quick` | The gates that make up the quick run |

The address sanitizer and the race detector cannot run at the same time, so
`--asan` and `--tsan` cannot be combined. The others compose.

The script also reads these environment variables:

| Variable | Default | What it does |
| --- | --- | --- |
| `GO` | `go` | The Go tool to use |
| `GOTOOLCHAIN` | `auto` | Which Go toolchain to fetch when the one installed is too old |
| `CGO_ENABLED` | `1` | Whether the C compiler is used |
| `COVERAGE_FLOOR` | `83.0` | The percentage of code the tests must cover |
| `FUZZ_SECONDS` | `30` | How long the fuzzer runs |

The Windows script finds the Go toolchain and the C compiler itself. A shell
that was opened before Go was installed carries a path that does not name it,
so the script looks in the path of the session, in the path the machine
holds, and in the place the installer puts it. Name a particular toolchain
with `-Go` when the one it finds is not the one you want.

## Licensing

Every file in this repository is licensed under the Apache License 2.0, and
the project follows the REUSE specification. Two rules cover the whole tree.

A file that can hold a comment carries its own header, at the top, before
anything else:

```
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
```

In Go that is a `//` comment block. In a shell script, a PowerShell script, a
YAML file or a Markdown file, use the comment syntax that format uses.

A file that cannot hold a comment is listed in `REUSE.toml` instead: the
rendered images, the JSON files and the two integrity locks. The licence text
itself lives in `LICENSES/Apache-2.0.txt`, and `LICENSE` at the root of the
repository carries the same text with the copyright filled in.

`THIRD-PARTY-NOTICES.md` lists the modules each program is built from and
their licences, and `THIRD-PARTY-LICENSES.txt` carries the full text of every
one. Both ship in every package. When a dependency is added, removed or
upgraded, run `go run ./scripts/licenses` to write the text and update the
tables by hand to match. `./build_test.sh --gate 15` checks both against what
the Go tool says each program is built from, and fails if either is stale.

## Diagrams

Every diagram is a Mermaid source file in `diagrams/`, and every rendered
image is a PNG beside it. A document shows the PNG as an image, and lists the
image and its source under a `Diagrams` heading at the bottom. It does not
embed the Mermaid block, because not every viewer draws one.

To render the diagrams:

```bash
./scripts/render-diagrams.sh
```

## The MCP server

The MCP tool surface is a contract with the clients that depend on it, so it
is hashed. After a reviewed change to a tool's name, description, schema or
annotations, regenerate the locks and the manifest and commit them with the
change:

```bash
go build -tags mcp -o dist/pqc-netgate ./cmd/pqc-netgate
./dist/pqc-netgate mcp --write-schema-lock
./dist/pqc-netgate mcp --write-safety-annotations-lock
./dist/pqc-netgate mcp --write-manifest
```

The build fails if the committed hashes do not match the code.
