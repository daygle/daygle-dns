# Fuzzing

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets (libFuzzer)
for the code that reads untrusted input. They need a nightly toolchain:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run dns_message            # until stopped, or a crash
cargo +nightly fuzz run zone_file -- -max_total_time=60
```

| Target | What it feeds | Reached from |
| --- | --- | --- |
| `dns_message` | Any bytes as a UDP or TCP query, through the whole dispatcher (policy, an authoritative zone, minimal ANY, cookies, RRL) | Every DNS client |
| `zone_file` | Text to the BIND zone-file importer | Zone import in the console and API |
| `blocklist` | A body in each blocklist format, and to format detection | Blocklists downloaded from third parties |
| `proxy_protocol` | Bytes to the PROXY protocol v1/v2 header reader | Load balancers in front of TCP, DoT and DoH |

CI runs each target for a minute on every push, without AddressSanitizer
(`--sanitizer none`): none of the targets reaches unsafe code, and without it
they run about five times as many inputs. Run with the default sanitizer
when fuzzing code that does.

A crash is saved under `fuzz/artifacts/<target>/`. Reproduce it with
`cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, and add
the input as a regression test next to the code it broke. Corpora
(`fuzz/corpus/`) and artifacts are not committed.

The fuzz crate is its own workspace (excluded from the main one) with its own
`Cargo.lock`, so its sanitizer build never touches the main build.
