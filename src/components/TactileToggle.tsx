interface Props {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  disabled?: boolean;
}

export function TactileToggle({ checked, onChange, label, disabled }: Props) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className="relative inline-flex items-center w-12 h-7 rounded-full tactile-well p-1 cursor-pointer transition-colors disabled:opacity-50 shrink-0"
    >
      <span
        className="w-5 h-5 rounded-full flex items-center justify-center transition-transform duration-200"
        style={{
          transform: checked ? 'translateX(20px)' : 'translateX(0px)',
          background: 'var(--bg-raised)',
          border: '1px solid var(--hairline)',
          boxShadow: '2px 2px 6px var(--shadow-dark), inset 0 1px 0 var(--rim-top)',
        }}
      >
        <span
          className="w-2 h-2 rounded-full transition-colors"
          style={{
            backgroundColor: checked ? 'var(--accent)' : 'var(--fg-muted)',
            boxShadow: checked ? '0 0 6px var(--accent)' : 'none',
          }}
        />
      </span>
    </button>
  );
}
