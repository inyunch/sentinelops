# What each docs/ file must contain

Read only the section for the file you are writing.

## 01-prfaq.md (Amazon Working Backwards)
- One-page press release: customer, problem, solution, one quote, how to start.
- External FAQ (customer questions) and internal FAQ (cost, risks, why now, what we will not build).

## 02-requirements.md (the spec)
- In scope / out of scope for this phase.
- Functional requirements, numbered.
- Acceptance criteria: testable sentences (given / when / then) for every requirement. These drive the tests and the reviews.
- SLIs and SLOs with an error budget (Google SRE style).
- Data sources, volumes, retention; compliance needs; monthly cost cap.

## 03-cost-model.md (FinOps)
- Unit cost (per wafer, per robot, per patient-month, ...).
- Low / medium / high usage scenarios with every assumption, source, and date.

## 04-architecture.md + docs/adr/
- Diagram (Mermaid), at least two options compared, the chosen one and why.
- One ADR per key decision: context, decision, alternatives, consequences.
- Well-Architected review output in docs/wa-review.md.

## 05-threat-model.md
- Assets, trust boundaries, attack surface, controls, mapped to NIST CSF 2.0 functions (Govern, Identify, Protect, Detect, Respond, Recover).

## 06-results.md
- Measured SLOs and actual cost against 02 and 03. Every number points to a command output, log, or dashboard.

## 07-retro.md
- What worked, what did not, harness fixes added, resume bullet draft (measured numbers only).
