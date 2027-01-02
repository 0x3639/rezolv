// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { lazy, type ComponentType, type LazyExoticComponent } from "react";

/** `React.lazy` for a component that is a named export. */
export function lazyNamed<K extends string, P>(
  load: () => Promise<Record<K, ComponentType<P>>>,
  name: K,
): LazyExoticComponent<ComponentType<P>> {
  return lazy(async () => ({ default: (await load())[name] }));
}
