// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Search, UserPlus, Users } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactElement } from "react";
import { Avatar, Button, EmptyState, ErrorState, SkeletonLines } from "../components/ui";
import { api, ApiError, formatRelativeTime } from "../lib";
import { useAuth, useToast } from "../providers";
import type { CustomerRecord, PaginatedResponse } from "../types/api";
import { CustomerDetailSheet } from "./CustomerDetailSheet";

export function CustomersPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const queryClient = useQueryClient();
  const toast = useToast();

  // Inline Create Customer bar state
  const [createName, setCreateName] = useState("");
  const [createEmail, setCreateEmail] = useState("");
  const [createCompany, setCreateCompany] = useState("");

  // Single debounced (250ms) search driving useInfiniteQuery
  const [searchInput, setSearchInput] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");

  // Selected customer for Radix Sheet
  const [selectedCustomerId, setSelectedCustomerId] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchInput.trim());
    }, 250);
    return () => {
      window.clearTimeout(timer);
    };
  }, [searchInput]);

  const customersQuery = useInfiniteQuery({
    queryKey: ["customers-list", orgId, debouncedQuery],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams();
      if (debouncedQuery.length > 0) {
        params.set("search", debouncedQuery);
      }
      if (pageParam) {
        params.set("cursor", pageParam);
      }
      const qs = params.toString();
      return api<PaginatedResponse<CustomerRecord>>(`/api/customers${qs ? `?${qs}` : ""}`, {
        signal,
      });
    },
    getNextPageParam: (lastPage) =>
      lastPage.hasMore && lastPage.nextCursor ? lastPage.nextCursor : undefined,
  });

  const customers = useMemo(() => {
    const seen = new Set<string>();
    const merged: CustomerRecord[] = [];
    for (const page of customersQuery.data?.pages ?? []) {
      for (const item of page.items) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          merged.push(item);
        }
      }
    }
    return merged;
  }, [customersQuery.data]);

  const createCustomerMutation = useMutation({
    mutationFn: () =>
      api<{ customer: CustomerRecord }>("/api/customers", {
        method: "POST",
        body: {
          name: createName.trim(),
          email: createEmail.trim(),
          company: createCompany.trim() || null,
        },
      }),
    onSuccess: async (res) => {
      setCreateName("");
      setCreateEmail("");
      setCreateCompany("");
      toast.success(`Created customer ${res.customer.name}.`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["customers-list"] }),
        queryClient.invalidateQueries({ queryKey: ["customers"] }),
      ]);
      setSelectedCustomerId(res.customer.id);
    },
    onError: (err: unknown) => {
      if (
        err instanceof ApiError &&
        err.status === 409 &&
        err.code === "identity_in_use" &&
        typeof err.details?.ownerCustomerId === "string"
      ) {
        toast.error("A customer with that email already exists. Opening their profile.");
        setSelectedCustomerId(err.details.ownerCustomerId);
        return;
      }
      toast.error(err instanceof Error ? err.message : "Failed to create customer.");
    },
  });

  const handleCreateSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!createName.trim() || !createEmail.trim() || createCustomerMutation.isPending) {
      return;
    }
    createCustomerMutation.mutate();
  };

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Customers</h1>
          <p className="page-subtitle">
            Manage customer profiles, email identities, ticket history, and privacy requests.
          </p>
        </div>
      </header>

      {/* Inline Create Customer bar */}
      <form
        onSubmit={handleCreateSubmit}
        className="card card--surface"
        aria-label="Create customer"
      >
        <div className="form-grid" style={{ alignItems: "end" }}>
          <div className="field">
            <label className="field-label" htmlFor="new-customer-name">
              Name
            </label>
            <input
              id="new-customer-name"
              className="input"
              placeholder="Jane Doe"
              value={createName}
              onChange={(e) => setCreateName(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="new-customer-email">
              Email
            </label>
            <input
              id="new-customer-email"
              type="email"
              className="input"
              placeholder="jane@example.com"
              value={createEmail}
              onChange={(e) => setCreateEmail(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="new-customer-company">
              Company
            </label>
            <input
              id="new-customer-company"
              className="input"
              placeholder="Optional"
              value={createCompany}
              onChange={(e) => setCreateCompany(e.target.value)}
            />
          </div>
          <div>
            <Button
              type="submit"
              variant="primary"
              fullWidth
              loading={createCustomerMutation.isPending}
            >
              <UserPlus size={15} aria-hidden="true" />
              Add customer
            </Button>
          </div>
        </div>
      </form>

      {/* Search bar */}
      <div className="field" style={{ maxWidth: "430px" }}>
        <label className="field-label" htmlFor="customers-search-input">
          Search customers
        </label>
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
            id="customers-search-input"
            type="search"
            className="input"
            style={{ paddingLeft: "36px" }}
            placeholder="Search by name or email…"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>
      </div>

      {/* Directory list */}
      {customersQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading customers">
          <SkeletonLines lines={6} />
        </div>
      ) : customersQuery.isError ? (
        <ErrorState
          title="Could not load customers"
          error={customersQuery.error}
          onRetry={() => {
            void customersQuery.refetch();
          }}
        />
      ) : customers.length === 0 ? (
        <EmptyState
          icon={<Users size={24} />}
          title={debouncedQuery ? "No matching customers" : "No customers yet"}
          description={
            debouncedQuery
              ? `No customers matched "${debouncedQuery}".`
              : "Add a customer above or wait for inbound support emails to create records."
          }
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Customer</th>
                  <th scope="col">Email</th>
                  <th scope="col">Company</th>
                  <th scope="col">Last contacted</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {customers.map((customer) => (
                  <tr key={customer.id}>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                        <Avatar name={customer.name} variant="customer" size="sm" />
                        <button
                          type="button"
                          onClick={() => setSelectedCustomerId(customer.id)}
                          style={{
                            fontWeight: 700,
                            color: "var(--link-fg)",
                            textAlign: "left",
                            background: "transparent",
                            border: 0,
                            padding: 0,
                          }}
                        >
                          {customer.name}
                        </button>
                      </div>
                    </td>
                    <td>{customer.email}</td>
                    <td>{customer.company ?? "—"}</td>
                    <td
                      style={{ fontVariantNumeric: "tabular-nums", color: "var(--fg-secondary)" }}
                    >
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
              </tbody>
            </table>
          </div>

          {customersQuery.hasNextPage ? (
            <div style={{ display: "flex", justifyContent: "center" }}>
              <Button
                variant="secondary"
                size="sm"
                loading={customersQuery.isFetchingNextPage}
                onClick={() => {
                  void customersQuery.fetchNextPage();
                }}
              >
                Load more
              </Button>
            </div>
          ) : null}
        </div>
      )}

      {selectedCustomerId !== null ? (
        <CustomerDetailSheet
          key={selectedCustomerId}
          customerId={selectedCustomerId}
          open
          onOpenChange={(nextOpen) => {
            if (!nextOpen) {
              setSelectedCustomerId(null);
            }
          }}
          onSelectCustomer={(nextId) => setSelectedCustomerId(nextId)}
        />
      ) : null}
    </div>
  );
}

export default CustomersPage;
