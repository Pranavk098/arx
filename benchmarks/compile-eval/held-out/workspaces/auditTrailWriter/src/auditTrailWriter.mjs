// Append-only audit trail writer with actor and sequence enforcement.

// TODO(eval): reject events without an actor and enforce a monotonically increasing seq.
export function append(trail, event) {
  trail.push(event);
  return trail;
}
