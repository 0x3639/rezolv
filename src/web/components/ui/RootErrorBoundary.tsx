// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Component, type ErrorInfo, type ReactNode } from "react";
import { Button } from "./Button";

export interface RootErrorBoundaryProps {
  readonly children: ReactNode;
  readonly fallback?: (error: Error, reset: () => void) => ReactNode;
}

interface RootErrorBoundaryState {
  readonly error: Error | null;
}

export class RootErrorBoundary extends Component<RootErrorBoundaryProps, RootErrorBoundaryState> {
  override state: RootErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: unknown): RootErrorBoundaryState {
    return {
      error:
        error instanceof Error ? error : new Error("An unexpected application error occurred."),
    };
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("[Rezolv] Unhandled UI error:", error, info.componentStack);
  }

  private readonly handleReset = (): void => {
    this.setState({ error: null });
  };

  override render(): ReactNode {
    const { error } = this.state;
    if (!error) {
      return this.props.children;
    }

    if (this.props.fallback) {
      return this.props.fallback(error, this.handleReset);
    }

    return (
      <main className="app-loading" role="alert">
        <div className="error-state" style={{ maxWidth: "460px", width: "100%" }}>
          <h1 className="error-state-title">Something went wrong</h1>
          <p className="error-state-description">
            {error.message || "The interface hit an unexpected error."}
          </p>
          <div className="form-actions">
            <Button variant="ghost" size="sm" onClick={this.handleReset}>
              Try again
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                window.location.reload();
              }}
            >
              Reload page
            </Button>
          </div>
        </div>
      </main>
    );
  }
}
