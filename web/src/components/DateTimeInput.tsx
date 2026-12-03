import { useEffect, useId, useState } from 'react';

const SHAPE = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ ,]+(\d{1,2}):(\d{2}))?$/;
const pad = (n: number) => String(n).padStart(2, '0');

/** "21/10/2026 17:30" (time optional, 00:00) → "2026-10-21T17:30"; null when it is not a real date. */
export function parseLocalDateTime(text: string): string | null {
  const m = SHAPE.exec(text.trim());
  if (!m) return null;
  const [day, month, year, hour, minute] = [m[1], m[2], m[3], m[4] ?? '0', m[5] ?? '0'].map(Number);
  const date = new Date(year, month - 1, day, hour, minute);
  const real = date.getFullYear() === year && date.getMonth() === month - 1 && date.getDate() === day && hour < 24 && minute < 60;
  return real ? `${year}-${pad(month)}-${pad(day)}T${pad(hour)}:${pad(minute)}` : null;
}

/** "2026-10-21T17:30" → "21/10/2026 17:30". */
export function formatLocalDateTime(value: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(value);
  return m ? `${m[3]}/${m[2]}/${m[1]} ${m[4]}:${m[5]}` : '';
}

/**
 * Date and time as dd/mm/aaaa hh:mm, whatever the browser's language. The native datetime-local
 * field follows the browser (mm/dd/yyyy on an English one), which read as a bug in a pt-BR console.
 * Same contract as that field: `value` and `onChange` use "YYYY-MM-DDTHH:mm" in local time, and an
 * empty or still invalid text is reported as "".
 */
export function DateTimeInput({
  value,
  onChange,
  disabled,
  id,
  'aria-label': ariaLabel,
  'aria-describedby': describedBy,
}: {
  value: string;
  onChange: (value: string) => void;
  disabled?: boolean;
  /** `id` and `aria-describedby` are what <Field> passes to its control. */
  id?: string;
  'aria-label'?: string;
  'aria-describedby'?: string;
  'aria-invalid'?: boolean | 'true' | 'false';
}) {
  const hintId = useId();
  const [text, setText] = useState(() => formatLocalDateTime(value));
  // The owner changed the value (a reset, another preset): show it, unless it is what was typed.
  useEffect(() => {
    setText((current) => ((parseLocalDateTime(current) ?? '') === value ? current : formatLocalDateTime(value)));
  }, [value]);
  const invalid = text.trim() !== '' && parseLocalDateTime(text) === null;
  return (
    <>
      <input
        type="text"
        inputMode="numeric"
        autoComplete="off"
        placeholder="dd/mm/aaaa hh:mm"
        maxLength={16}
        value={text}
        disabled={disabled}
        id={id}
        aria-label={ariaLabel}
        aria-invalid={invalid || undefined}
        aria-describedby={[describedBy, invalid ? hintId : undefined].filter(Boolean).join(' ') || undefined}
        onChange={(e) => {
          setText(e.target.value);
          onChange(parseLocalDateTime(e.target.value) ?? '');
        }}
      />
      {invalid ? (
        <span id={hintId} className="field-error" role="alert">
          Use dd/mm/aaaa hh:mm.
        </span>
      ) : null}
    </>
  );
}
