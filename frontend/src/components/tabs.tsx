"use client";

import { type KeyboardEvent, type ReactNode, useRef } from "react";

export type TabSpec<T extends string> = { id: T; label: ReactNode };

export function tabId(prefix: string, id: string) {
  return `${prefix}-tab-${id}`;
}

export function panelId(prefix: string, id: string) {
  return `${prefix}-panel-${id}`;
}

/**
 * WAI-ARIA tabs: one tab is in the Tab order, and the arrow keys, Home and End move
 * between tabs. Pair with <TabPanel> using the same prefix.
 */
export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
  label,
  prefix,
  className = "",
  tabClassName,
}: {
  tabs: TabSpec<T>[];
  active: T;
  onChange: (id: T) => void;
  label: string;
  prefix: string;
  className?: string;
  tabClassName: (selected: boolean) => string;
}) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});

  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let next: number | null = null;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    if (next === null) return;
    event.preventDefault();
    const target = tabs[next];
    onChange(target.id);
    refs.current[target.id]?.focus();
  }

  return (
    <div role="tablist" aria-label={label} className={className}>
      {tabs.map((tab, index) => {
        const selected = tab.id === active;
        return (
          <button
            key={tab.id}
            ref={(element) => {
              refs.current[tab.id] = element;
            }}
            type="button"
            role="tab"
            id={tabId(prefix, tab.id)}
            aria-selected={selected}
            // Only the active panel is rendered, so only it can be referenced.
            aria-controls={selected ? panelId(prefix, tab.id) : undefined}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(tab.id)}
            onKeyDown={(event) => onKeyDown(event, index)}
            className={tabClassName(selected)}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel({
  prefix,
  id,
  children,
  className = "",
}: {
  prefix: string;
  id: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      role="tabpanel"
      id={panelId(prefix, id)}
      aria-labelledby={tabId(prefix, id)}
      className={className}
    >
      {children}
    </div>
  );
}
