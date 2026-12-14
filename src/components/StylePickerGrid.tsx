import { Check } from 'lucide-react';
import type { UiStyle } from '../types';

interface StyleOption {
  id: UiStyle;
  name: string;
  desc: string;
  previewBoxStyle: React.CSSProperties;
  pillStyle: React.CSSProperties;
  isSquareDot?: boolean;
}

const STYLE_OPTIONS: StyleOption[] = [
  {
    id: 'swiss',
    name: 'Швейцарский',
    desc: 'Сетка, чёткие линии и табличные цифры',
    previewBoxStyle: {
      borderRadius: 8,
      border: '1px solid var(--hairline)',
      background: 'var(--bg-raised)',
    },
    pillStyle: {
      borderRadius: 6,
      border: '1px solid var(--hairline)',
      background: 'var(--bg-recessed)',
    },
    isSquareDot: true,
  },
  {
    id: 'liquid_glass',
    name: 'Жидкое стекло',
    desc: 'Матовое преломление и блики',
    previewBoxStyle: {
      borderRadius: 14,
      border: '1px solid var(--glass-border)',
      background: 'var(--glass-bg)',
      backdropFilter: 'blur(10px)',
    },
    pillStyle: {
      borderRadius: 9999,
      border: '1px solid var(--glass-border)',
      background: 'color-mix(in srgb, var(--bg-recessed) 75%, transparent)',
    },
  },
  {
    id: 'skeuomorphism',
    name: 'Скевоморфизм',
    desc: 'Тактильные фаски и глубина',
    previewBoxStyle: {
      borderRadius: 12,
      border: '1px solid var(--hairline)',
      background: 'linear-gradient(180deg, color-mix(in srgb, var(--bg-raised) 94%, #fff), var(--bg-raised))',
      boxShadow: '0 4px 12px var(--shadow-dark), inset 0 1px 0 var(--rim-top)',
    },
    pillStyle: {
      borderRadius: 10,
      border: '1px solid var(--hairline)',
      background: 'var(--bg-recessed)',
      boxShadow: 'inset 0 2px 5px var(--shadow-dark)',
    },
  },
  {
    id: 'neumorphism',
    name: 'Неоморфизм',
    desc: 'Мягкий рельеф с двойными тенями',
    previewBoxStyle: {
      borderRadius: 14,
      background: 'var(--bg-base)',
      boxShadow: '6px 6px 14px var(--shadow-dark), -4px -4px 10px var(--shadow-light)',
    },
    pillStyle: {
      borderRadius: 9999,
      background: 'var(--bg-base)',
      boxShadow: 'inset 3px 3px 7px var(--shadow-dark), inset -2px -2px 5px var(--shadow-light)',
    },
  },
  {
    id: 'neobrutalism',
    name: 'Необрутализм',
    desc: 'Жирный контур и жёсткая тень',
    previewBoxStyle: {
      borderRadius: 8,
      border: '2px solid var(--fg-primary)',
      background: 'var(--bg-raised)',
      boxShadow: '3px 3px 0 var(--fg-primary)',
    },
    pillStyle: {
      borderRadius: 6,
      border: '2px solid var(--fg-primary)',
      background: 'var(--bg-recessed)',
      boxShadow: '2px 2px 0 var(--fg-primary)',
    },
    isSquareDot: true,
  },
  {
    id: 'claymorphism',
    name: 'Клейморфизм',
    desc: 'Объёмная матовая пластика',
    previewBoxStyle: {
      borderRadius: 18,
      border: '1px solid var(--hairline)',
      background: 'var(--bg-raised)',
      boxShadow: '6px 10px 18px var(--shadow-dark), inset 0 3px 6px var(--shadow-light)',
    },
    pillStyle: {
      borderRadius: 9999,
      background: 'var(--bg-recessed)',
      boxShadow: 'inset 2px 3px 6px var(--shadow-dark)',
    },
  },
];

interface Props {
  value: UiStyle;
  onChange: (style: UiStyle) => void;
}

export function StylePickerGrid({ value, onChange }: Props) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
      {STYLE_OPTIONS.map((opt) => {
        const active = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            onClick={() => onChange(opt.id)}
            style={{
              ...opt.previewBoxStyle,
              outline: active ? '2px solid var(--accent)' : 'none',
              outlineOffset: '2px',
            }}
            className="p-3 text-left transition-transform active:scale-[0.98] cursor-pointer flex flex-col gap-2.5"
          >
            {/* Mini preview capsule */}
            <div
              style={opt.pillStyle}
              className="px-2.5 py-2 flex items-center justify-between gap-2"
            >
              <div className="flex items-center gap-2">
                <span
                  className="w-3 h-3 shrink-0"
                  style={{
                    backgroundColor: 'var(--accent)',
                    borderRadius: opt.isSquareDot ? '3px' : '9999px',
                  }}
                />
                <span className="text-xs font-bold font-mono-num text-[var(--fg-primary)]">
                  ETW 6 мс
                </span>
              </div>
              {active && (
                <span
                  className="w-4 h-4 rounded-full flex items-center justify-center text-white shrink-0"
                  style={{ backgroundColor: 'var(--accent)' }}
                >
                  <Check className="w-2.5 h-2.5" />
                </span>
              )}
            </div>

            <div className="min-w-0">
              <div className="text-xs font-bold text-[var(--fg-primary)] truncate">
                {opt.name}
              </div>
              <div className="text-[11px] text-[var(--fg-muted)] truncate">
                {opt.desc}
              </div>
            </div>
          </button>
        );
      })}
    </div>
  );
}
