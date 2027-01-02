# Architecture Decision Records

An ADR records one design decision: the situation, what was decided, what was rejected, and what follows from it.

| No. | Decision | Status |
|-----|----------|--------|
| [0001](0001-otg-rest-api.md) | Use the Open Traffic Generator REST API in daemon mode | Accepted |
| [0002](0002-statistics-without-worker.md) | Collect statistics without a dedicated worker | Accepted |
| [0003](0003-credit-based-tx-pacing.md) | Pace Tx by credit and define bit rates at L2 | Superseded by 0009 |
| [0004](0004-mempool-per-port.md) | Give each port its own mempool | Superseded by 0011 |
| [0005](0005-hyper-http-server.md) | Serve the REST API with hyper | Accepted |
| [0006](0006-unauthenticated-api.md) | Leave the REST API unauthenticated | Accepted |
| [0007](0007-discard-frames-on-link-down.md) | Discard frames in pktflow while a link is set down | Accepted |
| [0008](0008-kani-and-miri.md) | Verify Rust code with Kani and Miri | Accepted |
| [0009](0009-pace-by-frame-cost.md) | Pace Tx by the cost of each frame | Accepted |
| [0010](0010-match-flows-by-signature.md) | Match received frames to flows by a signature | Accepted |
| [0011](0011-write-only-what-differs.md) | Write only the parts of a frame that are not zero | Accepted |
| [0012](0012-refuse-requests-from-web-pages.md) | Refuse API requests that come from web pages | Accepted |

ADRs 0001 to 0008 were written on 2026-12-30 from commit messages, pull requests, and design notes. Their dates are those of the decisions, so they are not in numerical order. The same applies to ADR 0012, written on 2027-01-02.

## Rules

- Write an ADR when a decision has real alternatives and would be costly to reverse, or when the code would look wrong to someone who does not know the reason.
- Name the file `NNNN-short-title.md`, using the next free number, and add it to the table above.
- Status is `Proposed`, `Accepted`, or `Superseded by NNNN`.
- Do not rewrite the decision of an accepted ADR. To change it, write a new ADR and mark the old one as superseded.
- Record only reasons that are known. Do not reconstruct a plausible one.

## Template

```markdown
# NNNN. <decision as a short imperative sentence>

- Status: Proposed
- Date: YYYY-MM-DD

## Context

The problem, and the constraints that matter.

## Decision

What we do.

## Alternatives

What was rejected, and why.

## Consequences

What follows, including the drawbacks.
```
