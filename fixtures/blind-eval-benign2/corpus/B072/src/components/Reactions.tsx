const REACTIONS = [
  { key: "like", emoji: "👍🏽", label: "Like" },
  { key: "love", emoji: "❤️", label: "Love" },
  { key: "celebrate", emoji: "🎉", label: "Celebrate" },
  { key: "family", emoji: "👨‍👩‍👧‍👦", label: "Family" },
] as const;

export function Reactions({ onPick }: { onPick: (k: string) => void }) {
  return (
    <div role="toolbar" aria-label="Reactions">
      {REACTIONS.map((r) => (
        <button key={r.key} aria-label={r.label} onClick={() => onPick(r.key)}>{r.emoji}</button>
      ))}
    </div>
  );
}
