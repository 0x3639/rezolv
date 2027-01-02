// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, GitMerge, MailPlus, Star, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  CheckboxField,
  ConfirmAlertDialog,
  ConfirmTargetDialog,
  KpiCard,
  QueryView,
  Sheet,
  TextAreaField,
  TextField,
} from "../components/ui";
import { useAppMutation } from "../hooks/useAppMutation";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useCustomer } from "../hooks/useWorkspaceData";
import { useWorkspace } from "../hooks/useWorkspace";
import {
  api,
  ApiError,
  encodePathSegment,
  formatRelativeTime,
  getErrorMessage,
  withQuery,
  type LabelMeta,
} from "../lib";
import { saveBlob } from "../lib/browser";
import { useToast } from "../providers/ToastProvider";
import type {
  CustomerDetailResponse,
  CustomerIdentityRecord,
  CustomerRecord,
  EraseCustomerResponse,
  MergeCustomersResponse,
  PaginatedResponse,
  TicketStatus,
} from "../types/api";

const STATUS_BADGE: Readonly<Record<TicketStatus, LabelMeta>> = {
  open: { label: "Open", tone: "green" },
  pending: { label: "Pending", tone: "amber" },
  waiting_customer: { label: "Waiting", tone: "blue" },
  resolved: { label: "Resolved", tone: "neutral" },
  closed: { label: "Closed", tone: "neutral" },
};

/** Everything that shows a customer, including the ticket list with its customer names. */
const CUSTOMER_KEYS = [["customer"], ["customers-list"], ["customers"], ["tickets"]] as const;

const customerPath = (id: string): string => `/api/customers/${encodePathSegment(id)}`;

/** Id of the customer that already owns the address, when that is why a request was refused. */
export function getIdentityOwnerId(error: unknown): string | null {
  const ownerId =
    error instanceof ApiError && error.code === "identity_in_use"
      ? error.details?.ownerCustomerId
      : null;
  return typeof ownerId === "string" ? ownerId : null;
}

type EditableField = "name" | "email" | "company" | "phone" | "notes";
type Edits = Partial<Record<EditableField, string>>;

/**
 * Edits laid over the live record. Only what the user changed is sent, so a form opened earlier
 * never puts back a primary email, phone or note that has been changed in the meantime.
 */
function useCustomerEdits(customer: CustomerRecord, success: string, errorFallback: string) {
  const queryClient = useQueryClient();
  const { orgId } = useWorkspace();
  const [edits, setEdits] = useState<Edits>({});

  const save = useAppMutation({
    mutationFn: async (submitted: Edits) => {
      const changes = Object.entries(submitted)
        .map(([field, value]) => [field, value.trim() || null] as const)
        .filter(([field, value]) => value !== customer[field as EditableField]);
      return changes.length > 0
        ? api<{ customer: CustomerRecord }>(customerPath(customer.id), {
            method: "PATCH",
            body: Object.fromEntries(changes),
          })
        : { customer };
    },
    onSuccess: (saved, submitted) => {
      queryClient.setQueryData<CustomerDetailResponse>(
        ["customer", orgId, customer.id],
        (detail) => detail && { ...detail, ...saved },
      );
      // Keeps what was typed while the request was running.
      setEdits((prev) =>
        Object.fromEntries(
          Object.entries(prev).filter(
            ([field, value]) => value !== submitted[field as EditableField],
          ),
        ),
      );
    },
    invalidate: CUSTOMER_KEYS,
    success,
    errorFallback,
  });

  const field = (name: EditableField) => ({
    id: `cust-${name}-${customer.id}`,
    value: edits[name] ?? customer[name] ?? "",
    onChange: (value: string) => setEdits((prev) => ({ ...prev, [name]: value })),
  });
  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!save.isPending && edits.name?.trim() !== "" && edits.email?.trim() !== "") {
      save.mutate(edits);
    }
  };
  return { field, handleSubmit, saving: save.isPending };
}

function ProfileForm({ customer }: { readonly customer: CustomerRecord }): ReactElement {
  const { field, handleSubmit, saving } = useCustomerEdits(
    customer,
    "Customer profile saved.",
    "Failed to save customer profile.",
  );
  return (
    <form onSubmit={handleSubmit} className="stack">
      <h3 className="card-title">Profile</h3>
      <TextField label="Full name" required {...field("name")} />
      <TextField label="Primary email" type="email" required {...field("email")} />
      <div className="form-grid">
        <TextField label="Company" {...field("company")} />
        <TextField label="Phone" {...field("phone")} />
      </div>
      <div className="form-actions">
        <Button type="submit" variant="primary" size="sm" loading={saving}>
          Save profile
        </Button>
      </div>
    </form>
  );
}

function NotesForm({ customer }: { readonly customer: CustomerRecord }): ReactElement {
  const { field, handleSubmit, saving } = useCustomerEdits(
    customer,
    "Team notes saved.",
    "Failed to save team notes.",
  );
  return (
    <form onSubmit={handleSubmit} className="stack" style={{ gap: "8px" }}>
      <TextAreaField
        label="Team notes"
        placeholder="Private notes visible only to your support team…"
        {...field("notes")}
      />
      <div className="form-actions">
        <Button type="submit" variant="secondary" size="sm" loading={saving}>
          Save notes
        </Button>
      </div>
    </form>
  );
}

interface MergeSource {
  readonly id: string;
  readonly label: string;
}

interface IdentitiesProps {
  readonly customer: CustomerRecord;
  readonly identities: readonly CustomerIdentityRecord[];
  readonly canMerge: boolean;
  readonly onMerge: (source: MergeSource) => void;
  readonly onSelectCustomer: (customerId: string) => void;
}

function IdentitiesSection({
  customer,
  identities,
  canMerge,
  onMerge,
  onSelectCustomer,
}: IdentitiesProps): ReactElement {
  const [address, setAddress] = useState("");
  const [conflict, setConflict] = useState<{ email: string; ownerId: string } | null>(null);
  const identitiesPath = `${customerPath(customer.id)}/identities`;

  const add = useAppMutation({
    mutationFn: (email: string) =>
      api(identitiesPath, { method: "POST", body: { address: email, kind: "email" } }),
    onSuccess: () => {
      setAddress("");
      setConflict(null);
    },
    onError: (error, email) => {
      const ownerId = getIdentityOwnerId(error);
      if (!ownerId || ownerId === customer.id) {
        return false;
      }
      setConflict({ email, ownerId });
      return true;
    },
    invalidate: CUSTOMER_KEYS,
    success: "Email identity added.",
    errorFallback: "Failed to add email identity.",
  });

  const makePrimary = useAppMutation({
    mutationFn: (id: string) =>
      api(`${identitiesPath}/${encodePathSegment(id)}/primary`, { method: "PATCH" }),
    invalidate: CUSTOMER_KEYS,
    success: "Primary email updated.",
    errorFallback: "Failed to update primary email.",
  });

  const remove = useAppMutation({
    mutationFn: (id: string) =>
      api(`${identitiesPath}/${encodePathSegment(id)}`, { method: "DELETE" }),
    invalidate: CUSTOMER_KEYS,
    success: "Email identity removed.",
    errorFallback: "Failed to remove email identity.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (address.trim()) {
      add.mutate(address.trim());
    }
  };

  return (
    <section className="stack" style={{ gap: "10px" }}>
      <h3 className="card-title">Email identities</h3>
      <ul className="plain-list stack" style={{ gap: "6px" }}>
        {identities.map((identity) => (
          <li
            key={identity.id}
            className="row row--between"
            style={{
              flexWrap: "nowrap",
              gap: "8px",
              padding: "8px 10px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              fontSize: "var(--text-ui)",
            }}
          >
            <div className="row" style={{ minWidth: 0, gap: "6px" }}>
              <span style={{ overflowWrap: "anywhere" }}>{identity.address}</span>
              {identity.isPrimary ? <Badge tone="green">Primary</Badge> : null}
            </div>
            {!identity.isPrimary ? (
              <div className="row" style={{ flexWrap: "nowrap", flexShrink: 0, gap: "4px" }}>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={makePrimary.isPending}
                  onClick={() => makePrimary.mutate(identity.id)}
                >
                  <Star size={13} aria-hidden="true" />
                  Primary
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={`Remove ${identity.address}`}
                  disabled={remove.isPending}
                  onClick={() => remove.mutate(identity.id)}
                >
                  <Trash2 size={13} aria-hidden="true" />
                </Button>
              </div>
            ) : null}
          </li>
        ))}
      </ul>

      <form onSubmit={handleSubmit} className="input-group">
        <label className="sr-only" htmlFor={`cust-add-email-${customer.id}`}>
          Add email identity
        </label>
        <input
          id={`cust-add-email-${customer.id}`}
          type="email"
          className="input input--sm"
          placeholder="Add alternate email address…"
          value={address}
          onChange={(event) => {
            setAddress(event.target.value);
            setConflict(null);
          }}
        />
        <Button type="submit" variant="secondary" size="sm" loading={add.isPending}>
          <MailPlus size={14} aria-hidden="true" />
          Add
        </Button>
      </form>

      {conflict ? (
        <div className="banner banner--amber" role="alert">
          <div className="stack" style={{ gap: "8px", width: "100%" }}>
            <div>
              <strong>{conflict.email}</strong> already belongs to another customer.
            </div>
            <div className="form-actions" style={{ justifyContent: "flex-start" }}>
              {canMerge ? (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() =>
                    onMerge({
                      id: conflict.ownerId,
                      label: `${conflict.email} (${conflict.ownerId})`,
                    })
                  }
                >
                  <GitMerge size={14} aria-hidden="true" />
                  Merge into {customer.name}
                </Button>
              ) : null}
              <Button variant="ghost" size="sm" onClick={() => onSelectCustomer(conflict.ownerId)}>
                View existing customer
              </Button>
            </div>
          </div>
        </div>
      ) : null}
    </section>
  );
}

function MergeSearch({
  customer,
  onMerge,
}: Pick<IdentitiesProps, "customer" | "onMerge">): ReactElement {
  const { orgId } = useWorkspace();
  const [text, setText] = useState("");
  const search = useDebouncedValue(text.trim());
  const query = useQuery({
    queryKey: ["customers", orgId, "merge", search],
    enabled: search.length > 0,
    queryFn: ({ signal }) =>
      api<PaginatedResponse<CustomerRecord>>(withQuery("/api/customers", { search, limit: "10" }), {
        signal,
      }),
  });
  const candidates = search
    ? (query.data?.items ?? []).filter((candidate) => candidate.id !== customer.id)
    : [];

  return (
    <div className="field">
      <label className="field-label" htmlFor={`cust-merge-search-${customer.id}`}>
        Merge duplicate customer into {customer.name}
      </label>
      <input
        id={`cust-merge-search-${customer.id}`}
        type="search"
        className="input input--sm"
        placeholder="Search customer by name or email to merge…"
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      {query.isLoading ? <span className="field-hint">Searching…</span> : null}
      {query.isError ? <span className="field-error">{getErrorMessage(query.error)}</span> : null}
      {candidates.length > 0 ? (
        <ul className="plain-list stack" style={{ marginTop: "4px", gap: "4px" }}>
          {candidates.map((candidate) => (
            <li
              key={candidate.id}
              className="row row--between"
              style={{
                flexWrap: "nowrap",
                gap: "8px",
                padding: "6px 8px",
                borderRadius: "var(--radius-sm)",
                border: "1px solid var(--border-subtle)",
                backgroundColor: "var(--bg-canvas)",
                fontSize: "var(--text-ui)",
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div className="strong">{candidate.name}</div>
                <div className="meta">{candidate.email}</div>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  onMerge({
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
  );
}

function PrivacyControls({
  customer,
  onErased,
}: {
  readonly customer: CustomerRecord;
  readonly onErased: () => void;
}): ReactElement {
  const { isOwner } = useWorkspace();
  const toast = useToast();
  const [includeInternal, setIncludeInternal] = useState(false);
  const [eraseDialogOpen, setEraseDialogOpen] = useState(false);
  const privacyPath = `/api/privacy/customers/${encodePathSegment(customer.id)}`;

  const exportData = useAppMutation({
    mutationFn: async () => {
      const audience = includeInternal ? "internal" : "customer";
      const data = await api<unknown>(
        withQuery(`${privacyPath}/export`, { audience: includeInternal ? audience : null }),
      );
      saveBlob(
        new Blob([JSON.stringify(data, null, 2)], { type: "application/json;charset=utf-8" }),
        `rezolv-dsar-${audience}-${customer.id}.json`,
      );
    },
    success: "GDPR export downloaded.",
    errorFallback: "Failed to export customer data.",
  });

  const erase = useAppMutation({
    mutationFn: () => api<EraseCustomerResponse>(privacyPath, { method: "DELETE" }),
    onSuccess: ({ status, erasedTickets }) => {
      if (status === "scheduled") {
        toast.info("Customer erasure scheduled and continuing in background.");
      } else {
        toast.success(`Customer data erased (${erasedTickets} tickets removed).`);
      }
      onErased();
    },
    invalidate: [["customers-list"], ["customers"], ["tickets"], ["ticket-counts"], ["dashboard"]],
    errorFallback: "Failed to erase customer data.",
  });

  return (
    <div className="stack" style={{ gap: "8px" }}>
      {isOwner ? (
        <CheckboxField checked={includeInternal} onChange={setIncludeInternal}>
          Include internal notes &amp; audit metadata (owner only)
        </CheckboxField>
      ) : null}
      <div className="row">
        <Button
          variant="ghost"
          size="sm"
          loading={exportData.isPending}
          onClick={() => exportData.mutate()}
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

      <ConfirmAlertDialog
        open={eraseDialogOpen}
        onOpenChange={setEraseDialogOpen}
        title="Erase customer permanently?"
        description={`This permanently deletes ${customer.name} (${customer.email}), all of their tickets, messages, and attachments. This action cannot be undone.`}
        confirmLabel="Erase permanently"
        busy={erase.isPending}
        onConfirm={() => erase.mutate()}
      />
    </div>
  );
}

function CustomerDetailContent({
  detail: { customer, identities, tickets },
  onSelectCustomer,
  onErased,
}: {
  readonly detail: CustomerDetailResponse;
  readonly onSelectCustomer: (customerId: string) => void;
  readonly onErased: () => void;
}): ReactElement {
  const { isAdmin } = useWorkspace();
  const [mergeSource, setMergeSource] = useState<MergeSource | null>(null);
  // Part of the keys below: a merge settles the search or address conflict that led to it.
  const [mergeCount, setMergeCount] = useState(0);

  const merge = useAppMutation({
    mutationFn: (source: MergeSource) =>
      api<MergeCustomersResponse>(`${customerPath(customer.id)}/merge`, {
        method: "POST",
        body: { sourceCustomerId: source.id },
      }),
    onSuccess: () => {
      setMergeSource(null);
      setMergeCount((count) => count + 1);
    },
    invalidate: CUSTOMER_KEYS,
    success: ({ movedTickets, movedIdentities }) =>
      `Merged customers (${movedTickets} tickets, ${movedIdentities} identities moved).`,
    errorFallback: "Failed to merge customers.",
  });

  const activeTickets = tickets.filter(
    ({ status }) => status !== "resolved" && status !== "closed",
  );

  return (
    <div className="stack" style={{ gap: "20px" }}>
      <div className="kpi-grid kpi-grid--three">
        <KpiCard label="Tickets" value={tickets.length} />
        <KpiCard label="Active" value={activeTickets.length} />
        <KpiCard label="Emails" value={identities.length} />
      </div>

      <ProfileForm customer={customer} />

      <IdentitiesSection
        key={mergeCount}
        customer={customer}
        identities={identities}
        canMerge={isAdmin}
        onMerge={setMergeSource}
        onSelectCustomer={onSelectCustomer}
      />

      <section className="stack" style={{ gap: "8px" }}>
        <h3 className="card-title">Ticket history</h3>
        {tickets.length === 0 ? (
          <p className="field-hint">No tickets for this customer yet.</p>
        ) : (
          <ul className="customer-history">
            {tickets.map((ticket) => {
              const status = STATUS_BADGE[ticket.status];
              return (
                <li key={ticket.id} className="customer-history-item">
                  <Link to={`/inbox/${encodePathSegment(ticket.id)}`}>
                    <span className="font-mono" style={{ fontSize: "var(--text-meta)" }}>
                      #{ticket.number}
                    </span>
                    <span className="truncate">{ticket.subject}</span>
                    <Badge tone={status.tone}>{status.label}</Badge>
                  </Link>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <NotesForm customer={customer} />

      {isAdmin ? (
        <section className="card card--surface stack" style={{ gap: "14px" }}>
          <h3 className="card-title">Administration &amp; Privacy</h3>
          <MergeSearch key={mergeCount} customer={customer} onMerge={setMergeSource} />
          <PrivacyControls customer={customer} onErased={onErased} />
        </section>
      ) : null}

      <ConfirmTargetDialog
        target={mergeSource}
        onClose={() => setMergeSource(null)}
        title="Merge customers?"
        description={({ label }) =>
          `All tickets, email identities, and CSAT surveys from ${label} will move into ${customer.name}. The source customer record will be permanently removed.`
        }
        confirmLabel="Confirm merge"
        busy={merge.isPending}
        onConfirm={merge.mutate}
      />
    </div>
  );
}

interface CustomerDetailSheetProps {
  readonly customerId: string;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onSelectCustomer: (customerId: string) => void;
}

/** Customer profile editor; render it with the customer id as its key. */
export function CustomerDetailSheet({
  customerId,
  open,
  onOpenChange,
  onSelectCustomer,
}: CustomerDetailSheetProps): ReactElement {
  const { orgId } = useWorkspace();
  const query = useCustomer(orgId, customerId);

  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      eyebrow="Customer"
      title={query.data?.customer.name ?? "Customer details"}
      description={query.data?.customer.email}
    >
      <QueryView query={query} errorTitle="Could not load customer">
        {(detail) => (
          <CustomerDetailContent
            detail={detail}
            onSelectCustomer={onSelectCustomer}
            onErased={() => onOpenChange(false)}
          />
        )}
      </QueryView>
    </Sheet>
  );
}
