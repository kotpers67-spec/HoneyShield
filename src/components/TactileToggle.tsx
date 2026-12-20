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
      style={{
        backgroundColor: checked ? 'var(--accent)' : 'var(--bg-recessed)',
        borderColor: checked ? 'var(--accent)' : 'var(--hairline)',
      }}
      className="relative inline-flex items-center w-[52px] h-7 rounded-full border p-0.5 cursor-pointer transition-colors duration-200 disabled:opacity-55 shrink-0"
    >
      <span
        className="w-[22px] h-[22px] rounded-full bg-white transition-transform duration-200"
        style={{
          transform: checked ? 'translateX(24px)' : 'translateX(0px)',
          boxShadow: '0 2px 6px rgba(0, 0, 0, 0.28)',
        }}
      />
    </button>
  );
}
