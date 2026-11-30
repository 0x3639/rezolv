// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, GitMerge, MailPlus, Star, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  ErrorState,
  Sheet,
  SkeletonLines,
  type BadgeTone,
} from "../components/ui";
import { api, ApiError, encodePathSegment, formatRelativeTime } from "../lib";
import { useAuth, useToast } from "../providers";
import type {
  CustomerDetailResponse,
  CustomerIdentityRecord,
  CustomerRecord,
  EraseCustomerResponse,
  MergeCustomersResponse,
  PaginatedResponse,
  Role,
  TicketStatus,
} from "../types/api";

const STATUS_TONE: Readonly<Record<TicketStatus, BadgeTone>> = {
  open: "green",
  pending: "amber",
  waiting_customer: "blue",
  resolved: "neutral",
  closed: "neutral",
};

const STATUS_LABELS: Readonly<Record<TicketStatus, string>> = {
  open: "Open",
  pending: "Pending",
  waiting_customer: "Waiting",
  resolved: "Resolved",
  closed: "Closed",
};

interface IdentityConflictState {
  readonly email: string;
  readonly ownerCustomerId: string;
}

interface CustomerDetailContentProps {
  readonly detail: CustomerDetailResponse;
  readonly orgId: string;
  readonly role: Role;
  readonly onSelectCustomer: (customerId: string) => void;
  readonly onCustomerErased: () => void;
}

function CustomerDetailContent({
  detail,
  orgId,
  role,
  onSelectCustomer,
  onCustomerErased,
}: CustomerDetailContentProps): ReactElement {
  const { customer, identities, tickets } = detail;
  const queryClient = useQueryClient();
  const toast = useToast();

  const isAdminOrOwner = role === "admin" || role === "owner";
  const isOwner = role === "owner";

  // Profile form state (cleanly reset whenever CustomerDetailContent remounts on key={customer.id})
  const [name, setName] = useState(customer.name);
  const [email, setEmail] = useState(customer.email);
  const [company, setCompany] = useState(customer.company ?? "");
  const [phone, setPhone] = useState(customer.phone ?? "");

  // Team notes state
  const [notes, setNotes] = useState(customer.notes ?? "");

  // Identity creation + 409 conflict merge prompt state
  const [newIdentityEmail, setNewIdentityEmail] = useState("");
  const [identityConflict, setIdentityConflict] = useState<IdentityConflictState | null>(null);

  // Admin merge search (250ms debounce + AbortController)
  const [mergeQuery, setMergeQuery] = useState("");
  const [mergeCandidates, setMergeCandidates] = useState<readonly CustomerRecord[]>([]);
  const [mergeSearching, setMergeSearching] = useState(false);
  const [mergeSearchError, setMergeSearchError] = useState<string | null>(null);
  const [pendingMergeTarget, setPendingMergeTarget] = useState<{
    readonly id: string;
    readonly label: string;
  } | null>(null);

  // Admin GDPR Export & Erasure state
  const [includeInternalExport, setIncludeInternalExport] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [eraseDialogOpen, setEraseDialogOpen] = useState(false);

  const invalidateCustomerCaches = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["customer", orgId, customer.id] }),
      queryClient.invalidateQueries({ queryKey: ["customers-list"] }),
      queryClient.invalidateQueries({ queryKey: ["customers"] }),
    ]);
  };

  const updateProfileMutation = useMutation({
    mutationFn: () =>
      api<{ customer: CustomerRecord }>(`/api/customers/${encodePathSegment(customer.id)}`, {
        method: "PATCH",
        body: {
          name: name.trim(),
          email: email.trim(),
          company: company.trim() || null,
          phone: phone.trim() || null,
        },
      }),
    onSuccess: async () => {
      toast.success("Customer profile saved.");
      await invalidateCustomerCaches();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to save customer profile.");
    },
  });

  const saveNotesMutation = useMutation({
    mutationFn: () =>
      api<{ customer: CustomerRecord }>(`/api/customers/${encodePathSegment(customer.id)}`, {
        method: "PATCH",
        body: {
          notes: notes.trim() || null,
        },
      }),
    onSuccess: async () => {
      toast.success("Team notes saved.");
      await invalidateCustomerCaches();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to save team notes.");
    },
  });

  const addIdentityMutation = useMutation({
    mutationFn: (address: string) =>
      api<{ identity: CustomerIdentityRecord }>(
        `/api/customers/${encodePathSegment(customer.id)}/identities`,
        {
          method: "POST",
          body: { address, kind: "email" },
        },
      ),
    onSuccess: async () => {
      setNewIdentityEmail("");
      setIdentityConflict(null);
      toast.success("Email identity added.");
      await invalidateCustomerCaches();
    },
    onError: (err: unknown, address: string) => {
      if (err instanceof ApiError && err.status === 409 && err.code === "identity_in_use") {
        const ownerCustomerId =
          typeof err.details?.ownerCustomerId === "string" ? err.details.ownerCustomerId : null;
        if (ownerCustomerId && ownerCustomerId !== customer.id) {
          setIdentityConflict({ email: address, ownerCustomerId });
          return;
        }
      }
      toast.error(err instanceof Error ? err.message : "Failed to add email identity.");
    },
  });

  const setPrimaryIdentityMutation = useMutation({
    mutationFn: (identityId: string) =>
      api(
        `/api/customers/${encodePathSegment(customer.id)}/identities/${encodePathSegment(identityId)}/primary`,
        { method: "PATCH" },
      ),
    onSuccess: async () => {
      toast.success("Primary email updated.");
      await invalidateCustomerCaches();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to update primary email.");
    },
  });

  const deleteIdentityMutation = useMutation({
    mutationFn: (identityId: string) =>
      api(
        `/api/customers/${encodePathSegment(customer.id)}/identities/${encodePathSegment(identityId)}`,
        { method: "DELETE" },
      ),
    onSuccess: async () => {
      toast.success("Email identity removed.");
      await invalidateCustomerCaches();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to remove email identity.");
    },
  });

  const mergeMutation = useMutation({
    mutationFn: (sourceCustomerId: string) =>
      api<MergeCustomersResponse>(`/api/customers/${encodePathSegment(customer.id)}/merge`, {
        method: "POST",
        body: { sourceCustomerId },
      }),
    onSuccess: async (result) => {
      setPendingMergeTarget(null);
      setIdentityConflict(null);
      setMergeQuery("");
      setMergeCandidates([]);
      toast.success(
        `Merged customers (${result.movedTickets} tickets, ${result.movedIdentities} identities moved).`,
      );
      await Promise.all([
        invalidateCustomerCaches(),
        queryClient.invalidateQueries({ queryKey: ["tickets"] }),
      ]);
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to merge customers.");
    },
  });

  const eraseMutation = useMutation({
    mutationFn: () =>
      api<EraseCustomerResponse>(`/api/privacy/customers/${encodePathSegment(customer.id)}`, {
        method: "DELETE",
      }),
    onSuccess: async (result) => {
      setEraseDialogOpen(false);
      if (result.status === "scheduled") {
        toast.info("Customer erasure scheduled and continuing in background.");
      } else {
        toast.success(`Customer data erased (${result.erasedTickets} tickets removed).`);
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["customers-list"] }),
        queryClient.invalidateQueries({ queryKey: ["customers"] }),
        queryClient.invalidateQueries({ queryKey: ["tickets"] }),
        queryClient.invalidateQueries({ queryKey: ["dashboard"] }),
      ]);
      onCustomerErased();
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to erase customer data.");
    },
  });

  // Debounced (250ms) + AbortController merge candidate search
  useEffect(() => {
    if (!isAdminOrOwner) {
      return;
    }
    const trimmed = mergeQuery.trim();
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      if (trimmed.length === 0) {
        setMergeCandidates([]);
        setMergeSearchError(null);
        setMergeSearching(false);
        return;
      }
      setMergeSearching(true);
      setMergeSearchError(null);
      void api<PaginatedResponse<CustomerRecord>>(
        `/api/customers?search=${encodeURIComponent(trimmed)}&limit=10`,
        { signal: controller.signal },
      )
        .then((res) => {
          if (controller.signal.aborted) {
            return;
          }
          setMergeCandidates(res.items.filter((item) => item.id !== customer.id));
          setMergeSearching(false);
        })
        .catch((err: unknown) => {
          if (controller.signal.aborted) {
            return;
          }
          setMergeSearching(false);
          setMergeSearchError(
            err instanceof Error ? err.message : "Failed to search customers to merge.",
          );
        });
    }, 250);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [customer.id, isAdminOrOwner, mergeQuery]);

  const handleProfileSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!name.trim() || !email.trim() || updateProfileMutation.isPending) {
      return;
    }
    updateProfileMutation.mutate();
  };

  const handleNotesSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saveNotesMutation.isPending) {
      return;
    }
    saveNotesMutation.mutate();
  };

  const handleAddIdentitySubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = newIdentityEmail.trim();
    if (!trimmed || addIdentityMutation.isPending) {
      return;
    }
    addIdentityMutation.mutate(trimmed);
  };

  const handleExportDsar = async () => {
    if (exporting) {
      return;
    }
    setExporting(true);
    try {
      const audience = isOwner && includeInternalExport ? "internal" : "customer";
      const url =
        audience === "internal"
          ? `/api/privacy/customers/${encodePathSegment(customer.id)}/export?audience=internal`
          : `/api/privacy/customers/${encodePathSegment(customer.id)}/export`;
      const payload = await api<unknown>(url, { method: "GET" });
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: "application/json;charset=utf-8",
      });
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = `rezolv-dsar-${audience}-${customer.id}.json`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
      toast.success("GDPR export downloaded.");
    } catch (err: unknown) {
      toast.error(err instanceof Error ? err.message : "Failed to export customer data.");
    } finally {
      setExporting(false);
    }
  };

  const openTicketCount = tickets.filter(
    (t) => t.status === "open" || t.status === "pending" || t.status === "waiting_customer",
  ).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
      {/* Metrics */}
      <div className="kpi-grid kpi-grid--three">
        <div className="kpi-card">
          <span className="kpi-label">Tickets</span>
          <span className="kpi-value">{tickets.length}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Active</span>
          <span className="kpi-value">{openTicketCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Emails</span>
          <span className="kpi-value">{identities.length}</span>
        </div>
      </div>

      {/* Profile edit form */}
      <form
        onSubmit={handleProfileSubmit}
        style={{ display: "flex", flexDirection: "column", gap: "12px" }}
      >
        <h3 className="card-title">Profile</h3>
        <div className="field">
          <label className="field-label" htmlFor={`cust-name-${customer.id}`}>
            Full name
          </label>
          <input
            id={`cust-name-${customer.id}`}
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label className="field-label" htmlFor={`cust-email-${customer.id}`}>
            Primary email
          </label>
          <input
            id={`cust-email-${customer.id}`}
            type="email"
            className="input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
        </div>
        <div className="form-grid">
          <div className="field">
            <label className="field-label" htmlFor={`cust-company-${customer.id}`}>
              Company
            </label>
            <input
              id={`cust-company-${customer.id}`}
              className="input"
              value={company}
              onChange={(e) => setCompany(e.target.value)}
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor={`cust-phone-${customer.id}`}>
              Phone
            </label>
            <input
              id={`cust-phone-${customer.id}`}
              className="input"
              value={phone}
              onChange={(e) => setPhone(e.target.value)}
            />
          </div>
        </div>
        <div className="form-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            loading={updateProfileMutation.isPending}
          >
            Save profile
          </Button>
        </div>
      </form>

      {/* Email Identities CRUD */}
      <section style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <h3 className="card-title">Email identities</h3>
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
          {identities.map((identity) => (
            <li
              key={identity.id}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
                padding: "8px 10px",
                borderRadius: "var(--radius-sm)",
                border: "1px solid var(--border-subtle)",
                fontSize: "var(--text-ui)",
              }}
            >
              <div
                style={{
                  minWidth: 0,
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                  flexWrap: "wrap",
                }}
              >
                <span style={{ overflowWrap: "anywhere" }}>{identity.address}</span>
                {identity.isPrimary ? <Badge tone="green">Primary</Badge> : null}
              </div>
              {!identity.isPrimary ? (
                <div style={{ display: "flex", alignItems: "center", gap: "4px", flexShrink: 0 }}>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={setPrimaryIdentityMutation.isPending}
                    onClick={() => setPrimaryIdentityMutation.mutate(identity.id)}
                  >
                    <Star size={13} aria-hidden="true" />
                    Primary
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    aria-label={`Remove ${identity.address}`}
                    disabled={deleteIdentityMutation.isPending}
                    onClick={() => deleteIdentityMutation.mutate(identity.id)}
                  >
                    <Trash2 size={13} aria-hidden="true" />
                  </Button>
                </div>
              ) : null}
            </li>
          ))}
        </ul>

        <form onSubmit={handleAddIdentitySubmit} className="input-group">
          <label className="sr-only" htmlFor={`cust-add-email-${customer.id}`}>
            Add email identity
          </label>
          <input
            id={`cust-add-email-${customer.id}`}
            type="email"
            className="input input--sm"
            placeholder="Add alternate email address…"
            value={newIdentityEmail}
            onChange={(e) => {
              setNewIdentityEmail(e.target.value);
              if (identityConflict) {
                setIdentityConflict(null);
              }
            }}
          />
          <Button
            type="submit"
            variant="secondary"
            size="sm"
            loading={addIdentityMutation.isPending}
          >
            <MailPlus size={14} aria-hidden="true" />
            Add
          </Button>
        </form>

        {identityConflict ? (
          <div className="banner banner--amber" role="alert">
            <div style={{ display: "flex", flexDirection: "column", gap: "8px", width: "100%" }}>
              <div>
                <strong>{identityConflict.email}</strong> already belongs to another customer.
              </div>
              <div className="form-actions" style={{ justifyContent: "flex-start" }}>
                {isAdminOrOwner ? (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() =>
                      setPendingMergeTarget({
                        id: identityConflict.ownerCustomerId,
                        label: `${identityConflict.email} (${identityConflict.ownerCustomerId})`,
                      })
                    }
                  >
                    <GitMerge size={14} aria-hidden="true" />
                    Merge into {customer.name}
                  </Button>
                ) : null}
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => onSelectCustomer(identityConflict.ownerCustomerId)}
                >
                  View existing customer
                </Button>
              </div>
            </div>
          </div>
        ) : null}
      </section>

      {/* Ticket History */}
      <section style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
        <h3 className="card-title">Ticket history</h3>
        {tickets.length === 0 ? (
          <p className="field-hint">No tickets for this customer yet.</p>
        ) : (
          <ul className="customer-history">
            {tickets.map((ticket) => (
              <li key={ticket.id} className="customer-history-item">
                <Link to={`/inbox/${encodePathSegment(ticket.id)}`}>
                  <span style={{ fontFamily: "var(--font-mono)", fontSize: "var(--text-meta)" }}>
                    #{ticket.number}
                  </span>
                  <span
                    style={{
                      minWidth: 0,
                      overflow: "hidden",
                      textOverflow: "ellipsis",
                      whiteSpace: "nowrap",
                    }}
                  >
                    {ticket.subject}
                  </span>
                  <Badge tone={STATUS_TONE[ticket.status]}>{STATUS_LABELS[ticket.status]}</Badge>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Team Notes Editor */}
      <form
        key={`notes-${customer.id}`}
        onSubmit={handleNotesSubmit}
        style={{ display: "flex", flexDirection: "column", gap: "8px" }}
      >
        <div className="field">
          <label className="field-label" htmlFor={`cust-notes-${customer.id}`}>
            Team notes
          </label>
          <textarea
            id={`cust-notes-${customer.id}`}
            className="textarea"
            placeholder="Private notes visible only to your support team…"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
          />
        </div>
        <div className="form-actions">
          <Button type="submit" variant="secondary" size="sm" loading={saveNotesMutation.isPending}>
            Save notes
          </Button>
        </div>
      </form>

      {/* Admin/Owner Merge & GDPR Controls */}
      {isAdminOrOwner ? (
        <section
          className="card card--surface"
          style={{ display: "flex", flexDirection: "column", gap: "14px" }}
        >
          <h3 className="card-title">Administration &amp; Privacy</h3>

          {/* Merge workflow */}
          <div className="field">
            <label className="field-label" htmlFor={`cust-merge-search-${customer.id}`}>
              Merge duplicate customer into {customer.name}
            </label>
            <input
              id={`cust-merge-search-${customer.id}`}
              type="search"
              className="input input--sm"
              placeholder="Search customer by name or email to merge…"
              value={mergeQuery}
              onChange={(e) => setMergeQuery(e.target.value)}
            />
            {mergeSearching ? <span className="field-hint">Searching…</span> : null}
            {mergeSearchError ? <span className="field-error">{mergeSearchError}</span> : null}
            {mergeCandidates.length > 0 ? (
              <ul
                style={{
                  listStyle: "none",
                  margin: "4px 0 0",
                  padding: 0,
                  display: "flex",
                  flexDirection: "column",
                  gap: "4px",
                }}
              >
                {mergeCandidates.map((candidate) => (
                  <li
                    key={candidate.id}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "8px",
                      padding: "6px 8px",
                      borderRadius: "var(--radius-sm)",
                      border: "1px solid var(--border-subtle)",
                      backgroundColor: "var(--bg-canvas)",
                      fontSize: "var(--text-ui)",
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 700 }}>{candidate.name}</div>
                      <div style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                        {candidate.email}
                      </div>
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() =>
                        setPendingMergeTarget({
                          id: candidate.id,
                          label: `${candidate.name} (${candidate.email})`,
                        })
                      }
                    >
                      <GitMerge size={13} aria-hidden="true" />
                      Merge
                    </Button>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          {/* GDPR Export */}
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {isOwner ? (
              <label
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "8px",
                  fontSize: "var(--text-ui)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={includeInternalExport}
                  onChange={(e) => setIncludeInternalExport(e.target.checked)}
                />
                <span>Include internal notes &amp; audit metadata (owner only)</span>
              </label>
            ) : null}
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <Button
                variant="ghost"
                size="sm"
                loading={exporting}
                onClick={() => {
                  void handleExportDsar();
                }}
              >
                <Download size={14} aria-hidden="true" />
                Export GDPR JSON
              </Button>
              <Button variant="danger" size="sm" onClick={() => setEraseDialogOpen(true)}>
                <Trash2 size={14} aria-hidden="true" />
                Erase customer
              </Button>
            </div>
            <p className="field-hint">Last updated {formatRelativeTime(customer.updatedAt)}.</p>
          </div>
        </section>
      ) : null}

      {/* Merge ConfirmAlertDialog */}
      <ConfirmAlertDialog
        open={pendingMergeTarget !== null}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setPendingMergeTarget(null);
          }
        }}
        title="Merge customers?"
        description={
          pendingMergeTarget
            ? `All tickets, email identities, and CSAT surveys from ${pendingMergeTarget.label} will move into ${customer.name}. The source customer record will be permanently removed.`
            : ""
        }
        confirmLabel="Confirm merge"
        variant="danger"
        busy={mergeMutation.isPending}
        onConfirm={async () => {
          if (!pendingMergeTarget) {
            return;
          }
          await mergeMutation.mutateAsync(pendingMergeTarget.id);
        }}
      />

      {/* GDPR Erasure ConfirmAlertDialog */}
      <ConfirmAlertDialog
        open={eraseDialogOpen}
        onOpenChange={setEraseDialogOpen}
        title="Erase customer permanently?"
        description={`This permanently deletes ${customer.name} (${customer.email}), all of their tickets, messages, and attachments. This action cannot be undone.`}
        confirmLabel="Erase permanently"
        variant="danger"
        busy={eraseMutation.isPending}
        onConfirm={async () => {
          await eraseMutation.mutateAsync();
        }}
      />
    </div>
  );
}

export interface CustomerDetailSheetProps {
  readonly customerId: string | null;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onSelectCustomer: (customerId: string) => void;
}

export function CustomerDetailSheet({
  customerId,
  open,
  onOpenChange,
  onSelectCustomer,
}: CustomerDetailSheetProps): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const role: Role = session?.role ?? "agent";

  const detailQuery = useQuery({
    queryKey: ["customer", orgId, customerId],
    queryFn: ({ signal }) =>
      api<CustomerDetailResponse>(`/api/customers/${encodePathSegment(customerId ?? "")}`, {
        signal,
      }),
    enabled: open && Boolean(customerId),
  });

  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      eyebrow="Customer"
      title={detailQuery.data?.customer.name ?? "Customer details"}
      description={detailQuery.data?.customer.email}
    >
      {detailQuery.isPending ? (
        <SkeletonLines lines={6} />
      ) : detailQuery.isError ? (
        <ErrorState
          title="Could not load customer"
          error={detailQuery.error}
          onRetry={() => {
            void detailQuery.refetch();
          }}
        />
      ) : detailQuery.data ? (
        <CustomerDetailContent
          key={detailQuery.data.customer.id}
          detail={detailQuery.data}
          orgId={orgId}
          role={role}
          onSelectCustomer={onSelectCustomer}
          onCustomerErased={() => onOpenChange(false)}
        />
      ) : null}
    </Sheet>
  );
}

export default CustomerDetailSheet;
