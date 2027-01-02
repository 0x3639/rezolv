// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Eye, EyeOff, Search } from "lucide-react";
import {
  useState,
  type ComponentPropsWithRef,
  type CSSProperties,
  type ReactElement,
  type ReactNode,
} from "react";
import { toggleItem } from "../../lib/collections";
import { cn } from "../../lib/cn";
import { Banner } from "./Banner";
import { Button } from "./Button";

interface FieldProps {
  readonly id: string;
  readonly label: ReactNode;
  readonly hint?: ReactNode;
  readonly fieldStyle?: CSSProperties;
  /** Smaller control for dense rows. */
  readonly compact?: boolean;
}

type ControlProps<E extends "input" | "select" | "textarea"> = FieldProps &
  Omit<ComponentPropsWithRef<E>, "id" | "value" | "onChange" | "className"> & {
    readonly value: string;
  };

const hintId = (id: string, hint: ReactNode): string | undefined =>
  hint ? `${id}-hint` : undefined;

/** Label, control and hint laid out the way every form in the app does it. */
export function Field({
  id,
  label,
  hint,
  fieldStyle,
  children,
}: Omit<FieldProps, "compact"> & { readonly children: ReactNode }): ReactElement {
  return (
    <div className="field" style={fieldStyle}>
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      {children}
      {hint ? (
        <span id={hintId(id, hint)} className="field-hint">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

interface TextFieldProps extends ControlProps<"input"> {
  readonly onChange: (value: string) => void;
  /** Buttons shown next to the input. */
  readonly addon?: ReactNode;
}

export function TextField({
  id,
  label,
  hint,
  fieldStyle,
  compact,
  addon,
  onChange,
  ...input
}: TextFieldProps): ReactElement {
  const control = (
    <input
      id={id}
      className={cn("input", compact && "input--sm")}
      aria-describedby={hintId(id, hint)}
      onChange={(event) => onChange(event.target.value)}
      {...input}
    />
  );
  return (
    <Field id={id} label={label} hint={hint} fieldStyle={fieldStyle}>
      {addon ? (
        <div className="input-group">
          {control}
          {addon}
        </div>
      ) : (
        control
      )}
    </Field>
  );
}

type SearchInputProps = Omit<TextFieldProps, "label" | "hint" | "compact" | "addon" | "type">;

/** Full-width search box with a magnifier; give it a label with `Field` or `sr-only` text. */
export function SearchInput({ onChange, ...input }: SearchInputProps): ReactElement {
  return (
    <div style={{ position: "relative" }}>
      <Search
        size={15}
        aria-hidden="true"
        style={{
          position: "absolute",
          left: "12px",
          top: "50%",
          transform: "translateY(-50%)",
          color: "var(--fg-muted)",
          pointerEvents: "none",
        }}
      />
      <input
        type="search"
        className="input"
        style={{ paddingLeft: "36px" }}
        onChange={(event) => onChange(event.target.value)}
        {...input}
      />
    </div>
  );
}

/** Password-style input with a visibility toggle labelled `Show …` / `Hide …`. */
export function SecretField({
  secretName,
  ...props
}: Omit<TextFieldProps, "type" | "addon"> & { readonly secretName: string }): ReactElement {
  const [visible, setVisible] = useState(false);
  const Icon = visible ? EyeOff : Eye;
  return (
    <TextField
      {...props}
      type={visible ? "text" : "password"}
      addon={
        <Button
          variant="ghost"
          size="icon"
          aria-label={`${visible ? "Hide" : "Show"} ${secretName}`}
          aria-pressed={visible}
          onClick={() => setVisible((prev) => !prev)}
        >
          <Icon size={16} aria-hidden="true" />
        </Button>
      }
    />
  );
}

export function TextAreaField({
  id,
  label,
  hint,
  fieldStyle,
  onChange,
  ...textarea
}: Omit<ControlProps<"textarea">, "compact"> & {
  readonly onChange: (value: string) => void;
}): ReactElement {
  return (
    <Field id={id} label={label} hint={hint} fieldStyle={fieldStyle}>
      <textarea
        id={id}
        className="textarea"
        aria-describedby={hintId(id, hint)}
        onChange={(event) => onChange(event.target.value)}
        {...textarea}
      />
    </Field>
  );
}

interface SelectFieldProps<T extends string> extends Omit<ControlProps<"select">, "value"> {
  readonly value: T;
  readonly onChange: (value: T) => void;
  readonly options?: readonly { readonly value: T; readonly label: string }[];
}

export function SelectField<T extends string>({
  id,
  label,
  hint,
  fieldStyle,
  compact,
  onChange,
  options = [],
  children,
  ...select
}: SelectFieldProps<T>): ReactElement {
  return (
    <Field id={id} label={label} hint={hint} fieldStyle={fieldStyle}>
      <select
        id={id}
        className={cn("select", compact && "select--sm")}
        aria-describedby={hintId(id, hint)}
        onChange={(event) => onChange(event.target.value as T)}
        {...select}
      >
        {children}
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </Field>
  );
}

interface CheckboxFieldProps {
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly disabled?: boolean;
  /** Aligns the box with the first line of a multi-line label. */
  readonly multiline?: boolean;
  readonly style?: CSSProperties;
  readonly children: ReactNode;
}

export function CheckboxField({
  checked,
  onChange,
  disabled,
  multiline = false,
  style,
  children,
}: CheckboxFieldProps): ReactElement {
  return (
    <label className={cn("check-row", multiline && "check-row--multiline")} style={style}>
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        disabled={disabled}
      />
      <span>{children}</span>
    </label>
  );
}

/** Bordered set of checkboxes for machine-readable values such as API scopes or event names. */
export function CheckboxGroup<T extends string>({
  legend,
  values,
  selected,
  onChange,
  disabled,
  minColumnWidth,
}: {
  readonly legend: string;
  readonly values: readonly T[];
  readonly selected: readonly T[];
  readonly onChange: (selected: T[]) => void;
  readonly disabled?: boolean;
  readonly minColumnWidth: number;
}): ReactElement {
  return (
    <fieldset
      style={{
        border: "1px solid var(--border-subtle)",
        borderRadius: "var(--radius-sm)",
        padding: "12px",
        margin: 0,
      }}
    >
      <legend className="field-label" style={{ padding: "0 6px" }}>
        {legend}
      </legend>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: `repeat(auto-fit, minmax(${minColumnWidth}px, 1fr))`,
          gap: "8px",
        }}
      >
        {values.map((value) => (
          <CheckboxField
            key={value}
            checked={selected.includes(value)}
            onChange={() => onChange(toggleItem(selected, value))}
            disabled={disabled}
          >
            <span className="font-mono">{value}</span>
          </CheckboxField>
        ))}
      </div>
    </fieldset>
  );
}

export function FormError({
  message,
  style,
}: {
  readonly message: string | null;
  readonly style?: CSSProperties;
}): ReactElement | null {
  return message ? (
    <Banner tone="red" role="alert" style={style}>
      {message}
    </Banner>
  ) : null;
}
