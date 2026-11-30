// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent, type ReactElement } from "react";
import { Button, Modal } from "../../components/ui";
import { api } from "../../lib/api";
import { useToast } from "../../providers/ToastProvider";
import type {
  CreateTicketResponse,
  CustomerRecord,
  InboxesListResponse,
  PaginatedResponse,
  TicketPriority,
  TicketRecord,
} from "../../types/api";
import { TICKET_PRIORITY_OPTIONS } from "./constants";

export interface CreateTicketDialogProps {
  readonly orgId: string | undefined;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onCreated: (ticket: TicketRecord) => void;
}

export function CreateTicketDialog({
  orgId,
  open,
  onOpenChange,
  onCreated,
}: CreateTicketDialogProps): ReactElement {
  const queryClient = useQueryClient();
  const toast = useToast();
  const customerFieldRef = useRef<HTMLInputElement | null>(null);

  const [customerMode, setCustomerMode] = useState<"existing" | "new">("existing");
  const [customerSearch, setCustomerSearch] = useState("");
  const [selectedCustomerId, setSelectedCustomerId] = useState("");
  const [customerEmail, setCustomerEmail] = useState("");
  const [customerName, setCustomerName] = useState("");
  const [inboxId, setInboxId] = useState("");
  const [subject, setSubject] = useState("");
  const [priority, setPriority] = useState<TicketPriority>("normal");
  const [body, setBody] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const customersQuery = useQuery<PaginatedResponse<CustomerRecord>>({
    queryKey: ["customers", orgId, customerSearch.trim()],
    enabled: Boolean(orgId) && open,
    queryFn: ({ signal }) => {
      const q = customerSearch.trim();
      const params = new URLSearchParams({ limit: "25" });
      if (q.length > 0) {
        params.set("search", q);
      }
      return api<PaginatedResponse<CustomerRecord>>(`/api/customers?${params.toString()}`, {
        method: "GET",
        signal,
      });
    },
  });

  const inboxesQuery = useQuery<InboxesListResponse>({
    queryKey: ["inboxes", orgId],
    enabled: Boolean(orgId) && open,
    queryFn: ({ signal }) =>
      api<InboxesListResponse>("/api/organization/inboxes", {
        method: "GET",
        signal,
      }),
  });

  const activeInboxes = (inboxesQuery.data?.items ?? []).filter((ib) => ib.disabledAt === null);
  const effectiveInboxId =
    inboxId || activeInboxes.find((ib) => ib.isDefault)?.id || activeInboxes[0]?.id || "";

  const createMutation = useMutation<CreateTicketResponse, unknown, void>({
    mutationFn: async () => {
      const payload: Record<string, unknown> = {
        subject: subject.trim(),
        priority,
        bodyText: body.trim(),
        bodyFormat: "plain",
        kind: "message",
      };

      if (effectiveInboxId) {
        payload.inboxId = effectiveInboxId;
      }

      if (customerMode === "existing" && selectedCustomerId) {
        payload.customerId = selectedCustomerId;
      } else {
        payload.customerEmail = customerEmail.trim();
        if (customerName.trim().length > 0) {
          payload.customerName = customerName.trim();
        }
      }

      return api<CreateTicketResponse>("/api/tickets", {
        method: "POST",
        body: payload,
      });
    },
    onSuccess: (res) => {
      toast.success(`Ticket #${res.ticket.number} created.`);
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      void queryClient.invalidateQueries({ queryKey: ["customers"] });

      setCustomerSearch("");
      setSelectedCustomerId("");
      setCustomerEmail("");
      setCustomerName("");
      setSubject("");
      setPriority("normal");
      setBody("");
      setFormError(null);
      onOpenChange(false);
      onCreated(res.ticket);
    },
    onError: (err) => {
      const message = err instanceof Error ? err.message : "Could not create ticket.";
      setFormError(message);
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (customerMode === "existing" && !selectedCustomerId) {
      setFormError("Select an existing customer or switch to creating a new customer.");
      return;
    }
    if (customerMode === "new" && !customerEmail.trim()) {
      setFormError("Customer email address is required.");
      return;
    }
    if (!subject.trim()) {
      setFormError("Subject is required.");
      return;
    }
    if (!body.trim()) {
      setFormError("Initial message is required.");
      return;
    }
    setFormError(null);
    createMutation.mutate();
  };

  const customers = customersQuery.data?.items ?? [];

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="New ticket"
      description="Create a support conversation for an existing or new customer."
      size="md"
      onOpenAutoFocus={(event) => {
        if (customerFieldRef.current) {
          event.preventDefault();
          customerFieldRef.current.focus();
        }
      }}
      footer={
        <>
          <Button
            variant="ghost"
            disabled={createMutation.isPending}
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button
            type="submit"
            form="create-ticket-form"
            variant="primary"
            loading={createMutation.isPending}
          >
            Create ticket
          </Button>
        </>
      }
    >
      <form
        id="create-ticket-form"
        onSubmit={handleSubmit}
        style={{ display: "flex", flexDirection: "column", gap: "12px" }}
      >
        {formError ? (
          <div className="banner banner--red" role="alert">
            <span>{formError}</span>
          </div>
        ) : null}

        <div style={{ display: "flex", gap: "8px" }}>
          <Button
            variant={customerMode === "existing" ? "secondary" : "ghost"}
            size="sm"
            onClick={() => {
              setCustomerMode("existing");
              setFormError(null);
            }}
          >
            Existing customer
          </Button>
          <Button
            variant={customerMode === "new" ? "secondary" : "ghost"}
            size="sm"
            onClick={() => {
              setCustomerMode("new");
              setFormError(null);
            }}
          >
            New customer
          </Button>
        </div>

        {customerMode === "existing" ? (
          <>
            <div className="field">
              <label htmlFor="create-ticket-customer-search" className="field-label">
                Customer
              </label>
              <input
                ref={customerFieldRef}
                id="create-ticket-customer-search"
                data-autofocus="true"
                type="search"
                className="input"
                placeholder="Search customer by name or email…"
                value={customerSearch}
                onChange={(event) => setCustomerSearch(event.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor="create-ticket-customer-select" className="field-label">
                Select customer
              </label>
              <select
                id="create-ticket-customer-select"
                className="select"
                value={selectedCustomerId}
                onChange={(event) => {
                  setSelectedCustomerId(event.target.value);
                  setFormError(null);
                }}
              >
                <option value="">Choose a customer…</option>
                {customers.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.email})
                  </option>
                ))}
              </select>
            </div>
          </>
        ) : (
          <div className="form-grid">
            <div className="field">
              <label htmlFor="create-ticket-customer-email" className="field-label">
                Customer email
              </label>
              <input
                ref={customerFieldRef}
                id="create-ticket-customer-email"
                data-autofocus="true"
                type="email"
                className="input"
                placeholder="customer@example.com"
                value={customerEmail}
                onChange={(event) => setCustomerEmail(event.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="create-ticket-customer-name" className="field-label">
                Customer name
              </label>
              <input
                id="create-ticket-customer-name"
                type="text"
                className="input"
                placeholder="Jane Doe"
                value={customerName}
                onChange={(event) => setCustomerName(event.target.value)}
              />
            </div>
          </div>
        )}

        <div className="form-grid">
          <div className="field">
            <label htmlFor="create-ticket-inbox" className="field-label">
              Inbox
            </label>
            <select
              id="create-ticket-inbox"
              className="select"
              value={effectiveInboxId}
              onChange={(event) => setInboxId(event.target.value)}
            >
              {activeInboxes.length === 0 ? (
                <option value="">Default support inbox</option>
              ) : (
                activeInboxes.map((ib) => (
                  <option key={ib.id} value={ib.id}>
                    {ib.name} ({ib.emailAddress})
                  </option>
                ))
              )}
            </select>
          </div>

          <div className="field">
            <label htmlFor="create-ticket-priority" className="field-label">
              Priority
            </label>
            <select
              id="create-ticket-priority"
              className="select"
              value={priority}
              onChange={(event) => setPriority(event.target.value as TicketPriority)}
            >
              {TICKET_PRIORITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="create-ticket-subject" className="field-label">
            Subject
          </label>
          <input
            id="create-ticket-subject"
            type="text"
            className="input"
            placeholder="Brief summary of the request"
            maxLength={500}
            value={subject}
            onChange={(event) => setSubject(event.target.value)}
            required
          />
        </div>

        <div className="field">
          <label htmlFor="create-ticket-body" className="field-label">
            Initial message
          </label>
          <textarea
            id="create-ticket-body"
            className="textarea"
            placeholder="Write the initial message…"
            value={body}
            onChange={(event) => setBody(event.target.value)}
            required
          />
        </div>
      </form>
    </Modal>
  );
}
