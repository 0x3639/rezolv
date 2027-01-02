// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Fragment, type ReactElement, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, StatusDot } from "../../components/ui/Badge";
import { Sheet } from "../../components/ui/Dialog";
import { QueryView } from "../../components/ui/QueryView";
import { useCustomer } from "../../hooks/useWorkspaceData";
import { formatDateTime } from "../../lib/format";
import { buildInboxPath, type InboxFilters } from "./constants";

function InspectorSection({
  title,
  empty,
  children,
}: {
  readonly title: string;
  /** Shown instead of the children when there is nothing to list. */
  readonly empty: string | false;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div>
      <h3 className="kpi-label" style={{ marginBottom: "8px" }}>
        {title}
      </h3>
      {empty ? <p className="thread-msg-meta">{empty}</p> : children}
    </div>
  );
}

interface CustomerInspectorSheetProps {
  readonly orgId: string | undefined;
  readonly customerId: string;
  readonly filters: InboxFilters;
  readonly onClose: () => void;
}

/** Read-only customer profile next to a conversation. */
export function CustomerInspectorSheet({
  orgId,
  customerId,
  filters,
  onClose,
}: CustomerInspectorSheetProps): ReactElement {
  const query = useCustomer(orgId, customerId);

  return (
    <Sheet
      open
      onOpenChange={onClose}
      eyebrow="Customer"
      title={query.data?.customer.name ?? "Customer details"}
      description={query.data?.customer.email}
      compact
    >
      <QueryView query={query} errorTitle="Could not load customer details">
        {({ customer, identities, tags, tickets }) => (
          <div className="stack" style={{ gap: "18px" }}>
            <dl
              style={{
                display: "grid",
                gridTemplateColumns: "110px minmax(0, 1fr)",
                gap: "8px 12px",
                fontSize: "var(--text-ui)",
              }}
            >
              {[
                ["Email", customer.email],
                ["Company", customer.company || "—"],
                ["Phone", customer.phone || "—"],
                ["Since", formatDateTime(customer.createdAt)],
              ].map(([term, value]) => (
                <Fragment key={term}>
                  <dt className="strong" style={{ color: "var(--fg-muted)" }}>
                    {term}
                  </dt>
                  <dd style={{ overflowWrap: "anywhere" }}>{value}</dd>
                </Fragment>
              ))}
            </dl>

            <InspectorSection
              title="Identities"
              empty={identities.length === 0 && "No linked email identities."}
            >
              <ul className="plain-list stack" style={{ gap: "6px" }}>
                {identities.map((identity) => (
                  <li
                    key={identity.id}
                    className="row row--between"
                    style={{ fontSize: "var(--text-ui)" }}
                  >
                    <span style={{ overflowWrap: "anywhere" }}>{identity.address}</span>
                    {identity.isPrimary ? <Badge tone="blue">Primary</Badge> : null}
                  </li>
                ))}
              </ul>
            </InspectorSection>

            <InspectorSection title="Tags" empty={tags.length === 0 && "No customer tags."}>
              <div className="row" style={{ gap: "6px" }}>
                {tags.map((tag) => (
                  <Badge key={tag.id} tone="violet">
                    {tag.name}
                  </Badge>
                ))}
              </div>
            </InspectorSection>

            <InspectorSection title="Team notes" empty={false}>
              <p
                style={{
                  fontSize: "var(--text-ui)",
                  color: customer.notes ? "var(--fg-primary)" : "var(--fg-muted)",
                  whiteSpace: "pre-wrap",
                }}
              >
                {customer.notes || "No notes recorded for this customer."}
              </p>
            </InspectorSection>

            <InspectorSection
              title={`Recent tickets (${tickets.length})`}
              empty={tickets.length === 0 && "No ticket history."}
            >
              <ul className="customer-history">
                {tickets.map((ticket) => (
                  <li key={ticket.id} className="customer-history-item">
                    <Link to={buildInboxPath(ticket.id, filters)} onClick={onClose}>
                      <span className="ticket-number">#{ticket.number}</span>
                      <span className="truncate">{ticket.subject}</span>
                      <StatusDot status={ticket.status} compact />
                    </Link>
                  </li>
                ))}
              </ul>
            </InspectorSection>
          </div>
        )}
      </QueryView>
    </Sheet>
  );
}
