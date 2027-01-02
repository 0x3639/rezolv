// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Button } from "../../components/ui/Button";
import { Modal } from "../../components/ui/Dialog";
import { FormError, SelectField, TextAreaField, TextField } from "../../components/ui/Field";
import { useAppMutation } from "../../hooks/useAppMutation";
import { useDebouncedValue } from "../../hooks/useDebouncedValue";
import { useActiveInboxes } from "../../hooks/useWorkspaceData";
import { api } from "../../lib/api";
import { PRIORITY_OPTIONS } from "../../lib/labels";
import type {
  CreateTicketResponse,
  CustomerRecord,
  PaginatedResponse,
  TicketPriority,
  TicketRecord,
} from "../../types/api";

interface CreateTicketDialogProps {
  readonly orgId: string | undefined;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly onCreated: (ticket: TicketRecord) => void;
}

const EMPTY_FORM = {
  customerMode: "existing" as "existing" | "new",
  customerSearch: "",
  customerId: "",
  customerEmail: "",
  customerName: "",
  inboxId: "",
  subject: "",
  priority: "normal" as TicketPriority,
  body: "",
};

export function CreateTicketDialog({
  orgId,
  open,
  onOpenChange,
  onCreated,
}: CreateTicketDialogProps): ReactElement {
  const [form, setForm] = useState(EMPTY_FORM);
  const isNewCustomer = form.customerMode === "new";

  const search = useDebouncedValue(form.customerSearch.trim());
  const customersQuery = useQuery({
    queryKey: ["customers", orgId, "picker", search],
    enabled: Boolean(orgId) && open && !isNewCustomer,
    queryFn: ({ signal }) =>
      api<PaginatedResponse<CustomerRecord>>(
        `/api/customers?limit=25${search ? `&search=${encodeURIComponent(search)}` : ""}`,
        { signal },
      ),
  });
  const customers = customersQuery.data?.items ?? [];
  // A customer picked earlier no longer counts once a new search has taken them off the list.
  const customerId = customers.some((c) => c.id === form.customerId) ? form.customerId : "";

  const inboxes = useActiveInboxes(orgId, open).data ?? [];
  const inboxId =
    form.inboxId || inboxes.find((inbox) => inbox.isDefault)?.id || inboxes[0]?.id || "";

  const create = useAppMutation({
    mutationFn: () =>
      api<CreateTicketResponse>("/api/tickets", {
        method: "POST",
        body: {
          subject: form.subject.trim(),
          priority: form.priority,
          bodyText: form.body.trim(),
          bodyFormat: "plain",
          kind: "message",
          inboxId: inboxId || undefined,
          ...(isNewCustomer
            ? {
                customerEmail: form.customerEmail.trim(),
                customerName: form.customerName.trim() || undefined,
              }
            : { customerId }),
        },
      }),
    success: ({ ticket }) => `Ticket #${ticket.number} created.`,
    errorFallback: "Could not create ticket.",
    errorToast: false,
    invalidate: [["tickets"], ["ticket-counts"], ["dashboard"], ["customers"]],
    onSuccess: ({ ticket }) => {
      setForm(EMPTY_FORM);
      onOpenChange(false);
      onCreated(ticket);
    },
  });

  const change = (fields: Partial<typeof EMPTY_FORM>) => {
    setForm((prev) => ({ ...prev, ...fields }));
    create.setFormError(null);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!isNewCustomer && !customerId) {
      create.setFormError("Select an existing customer or switch to creating a new customer.");
    } else if (isNewCustomer && !form.customerEmail.trim()) {
      create.setFormError("Customer email address is required.");
    } else if (!form.subject.trim()) {
      create.setFormError("Subject is required.");
    } else if (!form.body.trim()) {
      create.setFormError("Initial message is required.");
    } else {
      create.mutate();
    }
  };

  const modeButton = (mode: typeof form.customerMode, label: string) => (
    <Button
      variant={form.customerMode === mode ? "secondary" : "ghost"}
      size="sm"
      onClick={() => change({ customerMode: mode })}
    >
      {label}
    </Button>
  );

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="New ticket"
      description="Create a support conversation for an existing or new customer."
      footer={
        <>
          <Button variant="ghost" disabled={create.isPending} onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="create-ticket-form"
            variant="primary"
            loading={create.isPending}
          >
            Create ticket
          </Button>
        </>
      }
    >
      <form id="create-ticket-form" onSubmit={handleSubmit} className="stack">
        <FormError message={create.formError} />

        <div className="row">
          {modeButton("existing", "Existing customer")}
          {modeButton("new", "New customer")}
        </div>

        {isNewCustomer ? (
          <div className="form-grid">
            <TextField
              id="create-ticket-customer-email"
              label="Customer email"
              type="email"
              placeholder="customer@example.com"
              value={form.customerEmail}
              onChange={(customerEmail) => change({ customerEmail })}
              required
            />
            <TextField
              id="create-ticket-customer-name"
              label="Customer name"
              placeholder="Jane Doe"
              value={form.customerName}
              onChange={(customerName) => change({ customerName })}
            />
          </div>
        ) : (
          <>
            <TextField
              id="create-ticket-customer-search"
              label="Customer"
              type="search"
              placeholder="Search customer by name or email…"
              value={form.customerSearch}
              onChange={(customerSearch) => change({ customerSearch })}
            />
            <SelectField
              id="create-ticket-customer-select"
              label="Select customer"
              value={customerId}
              onChange={(value) => change({ customerId: value })}
              options={customers.map((c) => ({ value: c.id, label: `${c.name} (${c.email})` }))}
            >
              <option value="">Choose a customer…</option>
            </SelectField>
          </>
        )}

        <div className="form-grid">
          <SelectField
            id="create-ticket-inbox"
            label="Inbox"
            value={inboxId}
            onChange={(value) => change({ inboxId: value })}
            options={inboxes.map((inbox) => ({
              value: inbox.id,
              label: `${inbox.name} (${inbox.emailAddress})`,
            }))}
          >
            {inboxes.length === 0 ? <option value="">Default support inbox</option> : null}
          </SelectField>
          <SelectField
            id="create-ticket-priority"
            label="Priority"
            value={form.priority}
            onChange={(priority) => change({ priority })}
            options={PRIORITY_OPTIONS}
          />
        </div>

        <TextField
          id="create-ticket-subject"
          label="Subject"
          placeholder="Brief summary of the request"
          maxLength={500}
          value={form.subject}
          onChange={(subject) => change({ subject })}
          required
        />
        <TextAreaField
          id="create-ticket-body"
          label="Initial message"
          placeholder="Write the initial message…"
          value={form.body}
          onChange={(body) => change({ body })}
          required
        />
      </form>
    </Modal>
  );
}
