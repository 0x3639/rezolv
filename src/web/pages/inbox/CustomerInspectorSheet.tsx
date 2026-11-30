// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { Link } from "react-router";
import { Badge, ErrorState, Sheet, SkeletonLines, StatusDot } from "../../components/ui";
import { api, encodePathSegment } from "../../lib/api";
import { formatDateTime } from "../../lib/format";
import type { CustomerDetailResponse } from "../../types/api";
import { buildInboxPath, type InboxFilters } from "./constants";

export interface CustomerInspectorSheetProps {
  readonly orgId: string | undefined;
  readonly customerId: string | null;
  readonly open: boolean;
  readonly filters: InboxFilters;
  readonly onOpenChange: (open: boolean) => void;
}

export function CustomerInspectorSheet({
  orgId,
  customerId,
  open,
  filters,
  onOpenChange,
}: CustomerInspectorSheetProps): ReactElement {
  const detailQuery = useQuery<CustomerDetailResponse>({
    queryKey: ["customer", orgId, customerId],
    enabled: Boolean(orgId && customerId && open),
    queryFn: ({ signal }) => {
      if (!customerId) {
        throw new Error("Customer ID is required.");
      }
      return api<CustomerDetailResponse>(`/api/customers/${encodePathSegment(customerId)}`, {
        method: "GET",
        signal,
      });
    },
  });

  const detail = detailQuery.data;

  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      eyebrow="Customer"
      title={detail?.customer.name ?? "Customer details"}
      description={detail?.customer.email}
      side="right"
      compact
    >
      {detailQuery.isLoading ? (
        <SkeletonLines lines={6} height={18} />
      ) : detailQuery.isError || !detail ? (
        <ErrorState
          title="Could not load customer details"
          error={detailQuery.error}
          onRetry={() => {
            void detailQuery.refetch();
          }}
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <dl
            style={{
              display: "grid",
              gridTemplateColumns: "110px minmax(0, 1fr)",
              gap: "8px 12px",
              margin: 0,
              fontSize: "var(--text-ui)",
            }}
          >
            <dt style={{ color: "var(--fg-muted)", fontWeight: 700 }}>Email</dt>
            <dd style={{ margin: 0, overflowWrap: "anywhere" }}>{detail.customer.email}</dd>

            <dt style={{ color: "var(--fg-muted)", fontWeight: 700 }}>Company</dt>
            <dd style={{ margin: 0 }}>{detail.customer.company || "—"}</dd>

            <dt style={{ color: "var(--fg-muted)", fontWeight: 700 }}>Phone</dt>
            <dd style={{ margin: 0 }}>{detail.customer.phone || "—"}</dd>

            <dt style={{ color: "var(--fg-muted)", fontWeight: 700 }}>Since</dt>
            <dd style={{ margin: 0 }}>{formatDateTime(detail.customer.createdAt)}</dd>
          </dl>

          <div>
            <h3 className="kpi-label" style={{ marginBottom: "8px" }}>
              Identities
            </h3>
            {detail.identities.length === 0 ? (
              <p className="thread-msg-meta" style={{ margin: 0 }}>
                No linked email identities.
              </p>
            ) : (
              <ul
                style={{
                  listStyle: "none",
                  margin: 0,
                  padding: 0,
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                }}
              >
                {detail.identities.map((ident) => (
                  <li
                    key={ident.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "8px",
                      fontSize: "var(--text-ui)",
                    }}
                  >
                    <span style={{ overflowWrap: "anywhere" }}>{ident.address}</span>
                    {ident.isPrimary ? <Badge tone="blue">Primary</Badge> : null}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div>
            <h3 className="kpi-label" style={{ marginBottom: "8px" }}>
              Tags
            </h3>
            {detail.tags.length === 0 ? (
              <p className="thread-msg-meta" style={{ margin: 0 }}>
                No customer tags.
              </p>
            ) : (
              <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                {detail.tags.map((tag) => (
                  <Badge key={tag.id} tone="violet">
                    {tag.name}
                  </Badge>
                ))}
              </div>
            )}
          </div>

          <div>
            <h3 className="kpi-label" style={{ marginBottom: "8px" }}>
              Team notes
            </h3>
            <p
              style={{
                margin: 0,
                fontSize: "var(--text-ui)",
                color: detail.customer.notes ? "var(--fg-primary)" : "var(--fg-muted)",
                whiteSpace: "pre-wrap",
              }}
            >
              {detail.customer.notes || "No notes recorded for this customer."}
            </p>
          </div>

          <div>
            <h3 className="kpi-label" style={{ marginBottom: "8px" }}>
              Recent tickets ({detail.tickets.length})
            </h3>
            {detail.tickets.length === 0 ? (
              <p className="thread-msg-meta" style={{ margin: 0 }}>
                No ticket history.
              </p>
            ) : (
              <ul className="customer-history">
                {detail.tickets.map((ticket) => (
                  <li key={ticket.id} className="customer-history-item">
                    <Link
                      to={buildInboxPath(ticket.id, filters)}
                      onClick={() => onOpenChange(false)}
                    >
                      <span className="ticket-number">#{ticket.number}</span>
                      <span
                        style={{
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {ticket.subject}
                      </span>
                      <StatusDot status={ticket.status} compact />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </Sheet>
  );
}
