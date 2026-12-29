---
name: chaos-experiment-template
description: Template for designing bounded chaos engineering experiments.
---

# Chaos experiment template

State a steady-state hypothesis, blast radius and abort conditions before injecting any fault.

## Procedure

1. Measure steady-state behavior using user-facing indicators.
2. Choose the smallest blast radius that tests the hypothesis.
3. Define automatic abort when error rates or latency exceed limits.
4. Record results and remediation items after the experiment.

## Notes

Run chaos experiments in staging first and never inject faults into shared dependencies without their owner present.
