// History of scans. An entry: { at, rules, partial, values: { [name]: number | null } }
const MAX_ENTRIES = 100;
const same = (a, b) => a && a.rules === b.rules && a.partial === b.partial && JSON.stringify(a.values) === JSON.stringify(b.values);

// Repeated scans without any change keep only the first and the latest, so the period stays visible without filling the list.
export function record(history, entry) {
  const list = same(history.at(-1), entry) && same(history.at(-2), entry) ? history.slice(0, -1) : [...history];
  return [...list, entry].slice(-MAX_ENTRIES);
}

// Points of one measure, split where a value is missing or the rating rules changed: a line there would suggest a real change.
export function segments(history, name) {
  const out = [];
  let open = null, rules = null;
  for (const e of history) {
    const value = e.values[name] ?? null;
    if (value === null) { open = null; continue; }
    if (!open || rules !== e.rules) out.push((open = []));
    rules = e.rules;
    open.push({ at: e.at, value, partial: e.partial });
  }
  return out;
}

// Upper end of a count axis: 1, 2 or 5 times a power of ten
export function ceiling(value) {
  if (value <= 5) return 5;
  const unit = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 5, 10].map((n) => n * unit).find((n) => n >= value);
}
