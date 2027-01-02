// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { UserPlus, Users } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Avatar,
  Button,
  DataTable,
  EmptyState,
  Field,
  LoadMore,
  Page,
  QueryView,
  SearchInput,
  TextField,
} from "../components/ui";
import { useAppMutation } from "../hooks/useAppMutation";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { usePagedList } from "../hooks/usePagedList";
import { useWorkspace } from "../hooks/useWorkspace";
import { api, formatRelativeTime } from "../lib";
import { useToast } from "../providers/ToastProvider";
import type { CustomerRecord } from "../types/api";
import { CustomerDetailSheet, getIdentityOwnerId } from "./CustomerDetailSheet";

const EMPTY_FORM = { name: "", email: "", company: "" };

function CreateCustomerForm({
  onOpenCustomer,
}: {
  readonly onOpenCustomer: (customerId: string) => void;
}): ReactElement {
  const toast = useToast();
  const [form, setForm] = useState(EMPTY_FORM);

  const create = useAppMutation({
    mutationFn: () =>
      api<{ customer: CustomerRecord }>("/api/customers", {
        method: "POST",
        body: {
          name: form.name.trim(),
          email: form.email.trim(),
          company: form.company.trim() || null,
        },
      }),
    onSuccess: ({ customer }) => {
      setForm(EMPTY_FORM);
      onOpenCustomer(customer.id);
    },
    onError: (error) => {
      const ownerId = getIdentityOwnerId(error);
      if (!ownerId) {
        return false;
      }
      toast.error("A customer with that email already exists. Opening their profile.");
      onOpenCustomer(ownerId);
      return true;
    },
    invalidate: [["customers-list"], ["customers"]],
    success: ({ customer }) => `Created customer ${customer.name}.`,
    errorFallback: "Failed to create customer.",
  });

  const field = (name: keyof typeof EMPTY_FORM) => ({
    id: `new-customer-${name}`,
    value: form[name],
    onChange: (value: string) => setForm((prev) => ({ ...prev, [name]: value })),
  });
  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (form.name.trim() && form.email.trim() && !create.isPending) {
      create.mutate();
    }
  };

  return (
    <form onSubmit={handleSubmit} className="card card--surface" aria-label="Create customer">
      <div className="form-grid" style={{ alignItems: "end" }}>
        <TextField label="Name" placeholder="Jane Doe" required {...field("name")} />
        <TextField
          label="Email"
          type="email"
          placeholder="jane@example.com"
          required
          {...field("email")}
        />
        <TextField label="Company" placeholder="Optional" {...field("company")} />
        <div>
          <Button type="submit" variant="primary" fullWidth loading={create.isPending}>
            <UserPlus size={15} aria-hidden="true" />
            Add customer
          </Button>
        </div>
      </div>
    </form>
  );
}

export function CustomersPage(): ReactElement {
  const { orgId } = useWorkspace();
  const [searchInput, setSearchInput] = useState("");
  const search = useDebouncedValue(searchInput.trim());
  const [selectedCustomerId, setSelectedCustomerId] = useState<string | null>(null);

  const list = usePagedList<CustomerRecord>({
    queryKey: ["customers-list", orgId],
    path: "/api/customers",
    params: { search },
  });

  return (
    <Page
      title="Customers"
      subtitle="Manage customer profiles, email identities, ticket history, and privacy requests."
    >
      <CreateCustomerForm onOpenCustomer={setSelectedCustomerId} />

      <Field
        id="customers-search-input"
        label="Search customers"
        fieldStyle={{ maxWidth: "430px" }}
      >
        <SearchInput
          id="customers-search-input"
          placeholder="Search by name or email…"
          value={searchInput}
          onChange={setSearchInput}
        />
      </Field>

      <QueryView
        query={list}
        errorTitle="Could not load customers"
        loadingLabel="Loading customers"
      >
        {(customers) =>
          customers.length === 0 ? (
            <EmptyState
              icon={<Users size={24} />}
              title={search ? "No matching customers" : "No customers yet"}
              description={
                search
                  ? `No customers matched "${search}".`
                  : "Add a customer above or wait for inbound support emails to create records."
              }
            />
          ) : (
            <div className="stack">
              <DataTable columns={["Customer", "Email", "Company", "Last contacted", "Actions"]}>
                {customers.map((customer) => (
                  <tr key={customer.id}>
                    <td>
                      <div className="row" style={{ flexWrap: "nowrap", gap: "10px" }}>
                        <Avatar name={customer.name} variant="customer" size="sm" />
                        <button
                          type="button"
                          className="strong"
                          onClick={() => setSelectedCustomerId(customer.id)}
                          style={{ color: "var(--link-fg)", textAlign: "left" }}
                        >
                          {customer.name}
                        </button>
                      </div>
                    </td>
                    <td>{customer.email}</td>
                    <td>{customer.company ?? "—"}</td>
                    <td className="tabular-nums" style={{ color: "var(--fg-secondary)" }}>
                      {customer.lastContactedAt
                        ? formatRelativeTime(customer.lastContactedAt)
                        : "—"}
                    </td>
                    <td>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setSelectedCustomerId(customer.id)}
                      >
                        Details
                      </Button>
                    </td>
                  </tr>
                ))}
              </DataTable>
              <LoadMore list={list} />
            </div>
          )
        }
      </QueryView>

      {selectedCustomerId !== null ? (
        <CustomerDetailSheet
          key={selectedCustomerId}
          customerId={selectedCustomerId}
          open
          onOpenChange={(open) => {
            if (!open) setSelectedCustomerId(null);
          }}
          onSelectCustomer={setSelectedCustomerId}
        />
      ) : null}
    </Page>
  );
}
