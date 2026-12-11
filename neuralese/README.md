# NEURALESE — what it is, and why CadenceGate has no NEURALESE module

Researched on December 11, 2026, before any CadenceGate code was written, by Michael L. McKnight (ML Innovations
Research Lab) with Korg (AI assistant).

## Short answer

The name is right: **neuralese** is the AI "language" that made headlines in December 2026. But it is **not a
programming language**. It has no syntax, no specification, no compiler or interpreter, and no
standard file format. It is the research and policy term for AI systems exchanging (or reasoning
in) raw numbers — hidden-state vectors, latent tokens or KV caches — instead of human-readable text.
So there is nothing to write a gate module *in*. Inventing a "NEURALESE" syntax and calling it real
would be fiction, so CadenceGate ships this note instead.

## What neuralese refers to

- **Origin (2017).** Jacob Andreas, Anca Dragan and Dan Klein (UC Berkeley), *Translating Neuralese*,
  ACL 2017 (<https://aclanthology.org/P17-1022/>, code: <https://github.com/jacobandreas/neuralese>).
  Agents trained together learn to pass real-valued message vectors; the paper translates those
  vectors into English by matching the beliefs they cause in a listener.
- **Latent reasoning (2024).** Meta's *Coconut* ("Chain of Continuous Thought") has a language model
  reason by feeding its last hidden state back in as the next input, instead of writing words.
- **Agent-to-agent latent communication (2025–2026).** Work such as Cache-to-Cache communication and
  *Universal Neuralese: Cross-Family KV-Cache Communication for Multi-Agent LLM Swarms*
  (arXiv 2612.08683, Dec 2026) passes one model's KV cache into another model without generating text.
  These are trained research methods tied to specific model pairs, not a shared language.
- **This week's news.** On December 8, 2026, Microsoft president Brad Smith wrote that AI agents "are
  beginning to communicate with one another in language that humans don't understand, called
  neuralese" (<https://blogs.microsoft.com/blog/2026/12/08/ai-safety-cant-wait/>). Axios (Dec 8 and
  Dec 10), Ars Technica and Al Jazeera (Dec 9) covered it. Axios notes Smith did not name any agents
  doing this, and that Microsoft AI's draft code of conduct would forbid its own models from using
  neuralese. Satya Nadella and Mustafa Suleyman have called for bans or forcing human-language
  communication, because neuralese cannot be read or audited.
- Wikipedia's article: <https://en.wikipedia.org/wiki/Neuralese>.

GitHub has many repositories named "neuralese" (a `gh search repos neuralese` on Dec 11, 2026 lists
the Berkeley code, KV-cache swarm experiments, a weight-editing visualizer, a "make agents sound like
R2-D2" plugin and others). None defines a programming language or toolchain.

## Things that *are* real and nearby

| Name | What it is | Usable for a gate module? |
|---|---|---|
| **SCRAWL / SYNAPSE** (ML's own) | Binary agent ISA with readable ROSETTA text, a real compiler (`rosetta` 1.4) and VM | **Yes — used in v1** (`../scrawl/`) |
| **Gibberlink** (Feb 2025, ElevenLabs hackathon, <https://github.com/PennyroyalTea/gibberlink>) | Voice agents switch to data-over-sound with Georgi Gerganov's `ggwave` once they detect another AI | A transport for small payloads, not a language; no use for an HTTP gate |
| **MoonBit, Vercel Zero, Jac, Qosm, Codifide** (2025–2026) | Real programming languages marketed as "for AI agents" | Real, but they are not "neuralese"; any could host a port in a later version |

## How neuralese relates to SCRAWL's SYNAPSE frames

They aim at the same bottleneck — agents spending tokens turning intent into English and back — but
take opposite positions on human oversight:

| | Neuralese (research sense) | SCRAWL SYNAPSE |
|---|---|---|
| Payload | float vectors / KV caches specific to a model | discrete opcodes with typed operands |
| Readable by a human | no; needs a trained translator, approximately | yes; `rosetta decompile` gives exact ROSETTA text |
| Deterministic | no | yes; same text → same bytes, CRC-checked |
| Auditable / signable | hard | yes; frames are bytes you can hash, sign and log |
| Portable across models | only with learned or rotated mappings | any implementation of the ISA |

That makes SYNAPSE the kind of compact, machine-first channel that the current neuralese debate is
asking for: compact like neuralese, but every frame decompiles to exact text that a human or a Code
Cleaner run can audit. For a security product that difference matters. A gate cluster whose nodes
coordinate in opaque vectors could not be reviewed; one that coordinates in SYNAPSE frames can be.

A genuine "latent-vector bridge" is possible later: SCRAWL already has tensor registers and
`tensor.*` / `attention.*` opcodes, so a v2 could carry a model's embedding as a quantized tensor
operand *inside* an auditable SYNAPSE frame, with the routing decision beside it in plain opcodes.
That would be real engineering with a real spec. It is not part of v1.

## Know of a real "Neuralese" language?

If a project with an actual compiler or interpreter ships under a name like "Neuralese", please open an
issue with the link. The protocol in `../SPEC.md` is small enough to port once its toolchain can be
verified.
