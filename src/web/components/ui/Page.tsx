// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useId, type ReactElement, type ReactNode } from "react";
import { cn } from "../../lib/cn";

/** Standard page: title, one-line explanation, actions and content. */
export function Page({
  title,
  subtitle,
  actions,
  children,
}: {
  readonly title: string;
  readonly subtitle: string;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">{title}</h1>
          <p className="page-subtitle">{subtitle}</p>
        </div>
        {actions ? <div className="page-header-actions">{actions}</div> : null}
      </header>
      {children}
    </div>
  );
}

interface SectionProps {
  readonly title: ReactNode;
  readonly children: ReactNode;
}

/** Region named by its heading. */
export function PageSection({ title, children }: SectionProps): ReactElement {
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="stack" style={{ gap: "10px" }}>
      <h2 id={headingId} className="card-title">
        {title}
      </h2>
      {children}
    </section>
  );
}

/** Card region named by its heading. */
export function CardSection({
  title,
  aside,
  surface = false,
  children,
}: SectionProps & {
  readonly aside?: ReactNode;
  readonly surface?: boolean;
}): ReactElement {
  const headingId = useId();
  return (
    <section className={cn("card", surface && "card--surface")} aria-labelledby={headingId}>
      <div className="card-header">
        <h2 id={headingId} className="card-title">
          {title}
        </h2>
        {aside}
      </div>
      {children}
    </section>
  );
}

export function KpiCard({
  label,
  value,
  meta,
}: {
  readonly label: string;
  readonly value: ReactNode;
  readonly meta?: ReactNode;
}): ReactElement {
  return (
    <div className="kpi-card">
      <KpiContent label={label} value={value} meta={meta} />
    </div>
  );
}

/** The spaces keep the parts apart when a surrounding link uses them as its name. */
export function KpiContent({
  label,
  value,
  meta,
}: {
  readonly label: string;
  readonly value: ReactNode;
  readonly meta?: ReactNode;
}): ReactElement {
  return (
    <>
      <span className="kpi-label">{label}</span> <span className="kpi-value">{value}</span>{" "}
      {meta ? <span className="kpi-meta">{meta}</span> : null}
    </>
  );
}

/** Horizontally scrollable table; `children` are its body rows. */
export function DataTable({
  columns,
  label,
  children,
}: {
  readonly columns: readonly ReactNode[];
  readonly label?: string;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div className="table-scroll">
      <table className="data-table" aria-label={label}>
        <thead>
          <tr>
            {columns.map((column, index) => (
              <th key={index} scope="col">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}
