<!--
SPDX-FileCopyrightText: 2026 Daniel Gardiner
SPDX-License-Identifier: Apache-2.0
-->

![pqc-netgate: TLS, QUIC & SSH handshake monitor, post-quantum key exchange verification, downgrade guard](pqc-netgate.jpg)

# Contributing to pqc-netgate

## Before you start

The project builds with Go 1.24 or later. There is no other toolchain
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

`THIRD-PARTY-NOTICES.md` lists the modules the project builds against and
their licences. When a dependency is added or removed, that table changes in
the same change.

## Writing

Source comments and documentation follow one style guide, and it is
deliberately short. The guide lives at the humanizer skill, and the rules
that matter most are these:

Write for the reader. Say what the code does and why, in the present tense,
and stop. A comment that repeats the line below it is noise.

Keep the register plain. Use short sentences. Prefer the active voice. Use
"is" and "has" rather than constructions that avoid them.

Leave out the patterns that make a text read as machine-written:

- em dashes, emoji and curly quotes
- headings in title case; headings are sentences
- boldface used as a list of inline headers
- lists of exactly three items, built for symmetry
- significance inflation ("pivotal", "crucial", "landscape", "showcase")
- analysis tails ("underscoring", "highlighting", "reflecting")
- negative parallelism ("it is not just X, it is Y")
- filler openers ("In order to", "At its core", "Let's dive in")
- signposting ("now let's look at")
- a heading followed by a sentence that only restates the heading
- a generic upbeat closing paragraph

Documentation is public. It is written for a reader who runs a platform or
makes the budget decision, not for the person who wrote the code. Never
mention internal process, build gates, test names or planning documents.

## Diagrams

Every diagram is a Mermaid source file in `diagrams/`, and every rendered
image is a PNG beside it. The document that uses the diagram embeds the
Mermaid block and adds a footnote that links to the PNG and to the source.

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

## Working notes

The working notes that drive the project are kept outside the repository.
They are not part of the product and are not committed.
