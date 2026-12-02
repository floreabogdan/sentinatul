# AI models (probe 2.0 plan 08 Task 20)

Current choice: **one model, the big one** (`Qwen3.6-35B-A3B-UD-IQ4_XS.gguf`, service `llm`). No candidate passed
every gate below, so there is no `llm-small` service and `SENTINEL_AI_URL_SMALL` stays empty: every kind,
the `small` ones included (cfgnote, dsplan, and plan 09's article, pathlabel), runs on the big URL.

## Host on 2026-11-29 (redwood-staging, i5-13500, 20 threads)

With only the big model loaded, 18:02 UTC:

```
$ free -g
               total        used        free      shared  buff/cache   available
Mem:              62          19           3           0          40          42
Swap:             31          13          18
$ docker stats --no-stream sentinel-llm
CONTAINER ID   NAME           CPU %     MEM USAGE / LIMIT   MEM %     NET I/O           BLOCK I/O         PIDS
37767685ab68   sentinel-llm   0.00%     6.734GiB / 22GiB    30.61%    5.29MB / 4.26MB   11.4GB / 33.5GB   29
```

42 GiB available ≥ 8 GiB (6 GiB gate + 2 GiB margin): the memory check did not stop the benchmark.

## Candidates

Vendor GGUFs only (the vendor's own Hugging Face organisation), checked on 2026-11-29.

| Design name | Model id | GGUF (vendor) | File, size | Licence | Kept |
|---|---|---|---|---|---|
| Granite 4.x 8B | ibm-granite/granite-4.1-8b | https://huggingface.co/ibm-granite/granite-4.1-8b-GGUF | granite-4.1-8b-Q4_K_M.gguf, 5.35 GB | Apache-2.0 (https://www.apache.org/licenses/LICENSE-2.0) | yes |
| Gemma 4 E4B | google/gemma-4-E4B-it | https://huggingface.co/google/gemma-4-E4B-it-qat-q4_0-gguf | gemma-4-E4B_q4_0-it.gguf, 5.15 GB (the mmproj file is not needed for text) | Apache-2.0 (card `license: apache-2.0`) | yes |
| Ministral 3 8B | mistralai/Ministral-3-8B-Instruct-2512 | https://huggingface.co/mistralai/Ministral-3-8B-Instruct-2512-GGUF | Ministral-3-8B-Instruct-2512-Q4_K_M.gguf, 5.20 GB | Apache-2.0 | yes |
| Qwen3.5 4B | Qwen/Qwen3.5-4B | none | — | Apache-2.0 | no: Qwen publishes no GGUF of Qwen3.5 (only Qwen3), community re-quantisations are out |
| Qwen3.5 9B | Qwen/Qwen3.5-9B | none | — | Apache-2.0 | no: same |

All three kept models loaded in the pinned image of `llm`
(`ghcr.io/ggml-org/llama.cpp:server@sha256:20db01dc9a92bff54a5b9fe4078caa52be6a0c1fa73859c6449e25b9cb67f998`,
log line `listening on http://0.0.0.0:8080`), flags `-t 6 -c 16384 -np 1 --reasoning off --no-webui`, with
`--memory 8g --cpus 7` (the limits `llm-small` would get), on `sentinel_internal`.

## Benchmark (tools/ai_bench.py, golden set of 20, 2026-11-29)

The deployed app (main, 3efb823) does not have `tools/ai_bench.py` yet, so the tool ran from a throwaway
container of the app image (`redwood/sentinel:local`) with the probe2 tree (f911692) mounted read-only, on
`sentinel_internal`. Peak RSS was sampled on the host with `docker stats` every 2 s during each run (the tool's
own column says `n/a` without `--container`, the app image has no docker CLI). The big model kept serving the
app during the runs.

| Model | tok/s | s/item | JSON valid % | agreement % | peak RSS |
|---|---|---|---|---|---|
| big (Qwen3.6-35B-A3B-UD-IQ4_XS) | 7.2 | 9.24 | 100.0 | 90.0 | 9.29 GiB |
| granite-4.1-8b-Q4_K_M | 5.8 | 17.42 | 100.0 | 85.0 | 7.74 GiB |
| gemma-4-E4B_q4_0-it | 9.8 | 5.26 | 100.0 | 75.0 | 3.48 GiB |
| Ministral-3-8B-Instruct-2512-Q4_K_M | 6.5 | 18.68 | 100.0 | 70.0 | 6.72 GiB |

tok/s = completion tokens ÷ the whole request time (prompt processing included).

## Gates

Agreement ≥ big − 5 = 85.0; s/item ≤ big ÷ 3 = 3.08; `available` with both loaded ≥ 6 GiB.

| Model | JSON valid 100 % | agreement ≥ 85 | s/item ≤ 3.08 | available ≥ 6 GiB (both loaded) | Result |
|---|---|---|---|---|---|
| granite-4.1-8b-Q4_K_M | PASS | PASS (85.0) | FAIL (17.42) | PASS (42) | FAIL |
| gemma-4-E4B_q4_0-it | PASS | FAIL (75.0) | FAIL (5.26) | PASS (46) | FAIL |
| Ministral-3-8B-Instruct-2512-Q4_K_M | PASS | FAIL (70.0) | FAIL (18.68) | PASS (43) | FAIL |

Why: the big model is a mixture of experts with about 3B active parameters, so on this CPU it answers as fast
as (or faster than) the dense 4–8B models, and more accurately. A small model would only cost memory.
Misses of the big model: article-4 (the "unclear" CPU side-channel item) and why-5 (did not use the words
"timed out").

Decision (Alix delegated it on 2026-11-29: "fa tu configuratiile pe sv"): keep the big model only; no
`llm-small`. The candidate files were removed from `data/models/` after the run. Re-run this benchmark when a
vendor publishes a small MoE model or the host gets a GPU.
