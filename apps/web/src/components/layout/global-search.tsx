import { ArrowDown, ArrowUp, ChevronRight, CornerDownLeft, Search, X } from "lucide-react";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";

import { type Engagement } from "@/lib/api";
import { buildSearchResults, type SearchResult } from "@/lib/search-index";
import { cn } from "@/lib/utils";

interface GlobalSearchProps {
  roles: readonly string[];
  engagements: Engagement[];
  activeItemId: string;
  onSelectNavItem: (itemId: string) => void;
  onSelectEngagement: (engagementId: string) => void;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function HighlightMatch({ text, query }: { text: string; query: string }): ReactNode {
  const tokens = query
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) {
    return text;
  }
  const regexp = new RegExp(`(${tokens.map(escapeRegExp).join("|")})`, "ig");
  const tokenSet = new Set(tokens);
  return text.split(regexp).map((part, index) =>
    tokenSet.has(part.toLowerCase()) ? (
      <mark
        key={`${part}-${index}`}
        className="rounded-[3px] bg-[var(--red-dim)] px-0.5 text-[var(--red-text)]"
      >
        {part}
      </mark>
    ) : (
      <span key={`${part}-${index}`}>{part}</span>
    ),
  );
}

function ResultRow({
  result,
  query,
  highlighted,
  activeItemId,
  index,
  rowRef,
  onHover,
  onSelect,
}: {
  result: SearchResult;
  query: string;
  highlighted: boolean;
  activeItemId: string;
  index: number;
  rowRef: (node: HTMLButtonElement | null) => void;
  onHover: () => void;
  onSelect: () => void;
}) {
  const Icon = result.icon;
  const isCurrentPage = result.kind === "page" && result.itemId === activeItemId;
  return (
    <button
      ref={rowRef}
      id={`global-search-option-${index}`}
      type="button"
      role="option"
      aria-selected={highlighted}
      onMouseEnter={onHover}
      onMouseDown={(event) => event.preventDefault()}
      onClick={onSelect}
      className={cn(
        "flex w-full items-center gap-2.5 rounded-[6px] px-2.5 py-2 text-left transition-colors",
        highlighted ? "bg-[var(--red-dim)] text-[var(--text)]" : "hover:bg-[var(--panel2)]",
      )}
    >
      <span
        className={cn(
          "flex size-7 shrink-0 items-center justify-center rounded-[6px] border",
          highlighted
            ? "border-[var(--red-border)] bg-[var(--panel)] text-[var(--red-text)]"
            : "border-[var(--line)] bg-[var(--panel2)] text-[var(--faint)]",
        )}
      >
        <Icon className="size-3.5" aria-hidden="true" />
      </span>
      <span className="min-w-0 flex-1">
        <span className="block truncate text-[12px] font-medium text-[var(--text)]">
          <HighlightMatch text={result.label} query={query} />
        </span>
        <span className="mt-0.5 block truncate text-[10.5px] text-[var(--faint)]">
          {result.kind === "page" ? result.path : result.subtitle}
        </span>
      </span>
      {isCurrentPage ? (
        <span className="mono shrink-0 rounded-[4px] border border-[var(--line)] bg-[var(--panel2)] px-1.5 py-0.5 text-[9px] uppercase tracking-[0.1em] text-[var(--faint)]">
          current
        </span>
      ) : (
        <ChevronRight
          className={cn(
            "size-3.5 shrink-0",
            highlighted ? "text-[var(--red-text)]" : "text-[var(--faint)]",
          )}
          aria-hidden="true"
        />
      )}
    </button>
  );
}

export function GlobalSearch({
  roles,
  engagements,
  activeItemId,
  onSelectNavItem,
  onSelectEngagement,
}: GlobalSearchProps) {
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const optionRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const results = useMemo(
    () => buildSearchResults(roles, engagements, query),
    [roles, engagements, query],
  );
  const highlighted = results.length > 0 ? Math.min(highlightedIndex, results.length - 1) : -1;
  const pageResults = results
    .map((result, index) => ({ result, index }))
    .filter((item) => item.result.kind === "page");
  const engagementResults = results
    .map((result, index) => ({ result, index }))
    .filter((item) => item.result.kind === "engagement");

  useEffect(() => {
    function handlePointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener("mousedown", handlePointerDown);
    return () => document.removeEventListener("mousedown", handlePointerDown);
  }, []);

  useEffect(() => {
    function handleSearchShortcut(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen(true);
        inputRef.current?.focus();
        inputRef.current?.select();
      }
    }
    window.addEventListener("keydown", handleSearchShortcut);
    return () => window.removeEventListener("keydown", handleSearchShortcut);
  }, []);

  useEffect(() => {
    if (!open || highlighted < 0) {
      return;
    }
    const node = optionRefs.current[highlighted];
    if (node && typeof node.scrollIntoView === "function") {
      node.scrollIntoView({ block: "nearest" });
    }
  }, [highlighted, open]);

  function selectResult(result: SearchResult) {
    setOpen(false);
    setQuery("");
    setHighlightedIndex(0);
    inputRef.current?.blur();
    if (result.kind === "page") {
      onSelectNavItem(result.itemId);
    } else {
      onSelectEngagement(result.engagementId);
      onSelectNavItem("overview");
    }
  }

  function handleInputKeyDown(event: ReactKeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (!open) {
        setOpen(true);
        return;
      }
      if (results.length > 0) {
        setHighlightedIndex((current) => (current + 1) % results.length);
      }
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (results.length > 0) {
        setHighlightedIndex((current) => (current - 1 + results.length) % results.length);
      }
      return;
    }
    if (event.key === "Enter" && open && highlighted >= 0) {
      const result = results[highlighted];
      if (result) {
        event.preventDefault();
        selectResult(result);
      }
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      inputRef.current?.blur();
    }
  }

  function renderOption(result: SearchResult, index: number) {
    return (
      <ResultRow
        key={result.key}
        result={result}
        query={query}
        highlighted={index === highlighted}
        activeItemId={activeItemId}
        index={index}
        rowRef={(node) => {
          optionRefs.current[index] = node;
        }}
        onHover={() => setHighlightedIndex(index)}
        onSelect={() => selectResult(result)}
      />
    );
  }

  return (
    <div ref={containerRef} role="search" className="relative flex min-w-0 justify-center">
      <label
        className={cn(
          "relative flex h-8 w-full items-center gap-2 rounded-[6px] border bg-[var(--panel2)] pl-2.5 pr-2 text-[12px] text-[var(--sub)] transition-colors",
          open
            ? "border-[var(--red-border)] text-[var(--text)]"
            : "border-[var(--line)] focus-within:border-[var(--red-border)] focus-within:text-[var(--text)]",
        )}
      >
        <Search className="size-3.5 shrink-0 text-[var(--faint)]" aria-hidden="true" />
        <span className="sr-only">Global search</span>
        <input
          ref={inputRef}
          type="search"
          role="combobox"
          aria-label="Global search"
          aria-expanded={open}
          aria-controls="global-search-results"
          aria-autocomplete="list"
          aria-activedescendant={
            open && highlighted >= 0 ? `global-search-option-${highlighted}` : undefined
          }
          autoComplete="off"
          spellCheck={false}
          placeholder="Search workspace…"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setHighlightedIndex(0);
            setOpen(true);
          }}
          onFocus={() => setOpen(true)}
          onKeyDown={handleInputKeyDown}
          className="h-full min-w-0 flex-1 bg-transparent text-[12px] text-[var(--text)] outline-none placeholder:text-[var(--faint)] [&::-webkit-search-cancel-button]:hidden"
        />
        {query ? (
          <button
            type="button"
            aria-label="Clear search"
            onMouseDown={(event) => event.preventDefault()}
            onClick={() => {
              setQuery("");
              setHighlightedIndex(0);
              inputRef.current?.focus();
            }}
            className="flex size-5 shrink-0 items-center justify-center rounded-[4px] text-[var(--faint)] transition-colors hover:bg-[var(--panel3)] hover:text-[var(--text)]"
          >
            <X className="size-3" aria-hidden="true" />
          </button>
        ) : (
          <kbd className="mono hidden shrink-0 rounded-[4px] border border-[var(--line)] bg-[var(--panel3)] px-1 text-[10px] text-[var(--faint)] sm:block">
            ⌘K
          </kbd>
        )}
      </label>

      {open ? (
        <div className="absolute left-1/2 top-[calc(100%+7px)] z-50 w-[440px] max-w-[calc(100vw-24px)] -translate-x-1/2 overflow-hidden rounded-[10px] border border-[var(--line-strong)] bg-[var(--panel)] shadow-2xl shadow-black/50">
          <div
            id="global-search-results"
            role="listbox"
            aria-label="Search results"
            className="max-h-[min(430px,calc(100vh-92px))] overflow-y-auto p-1.5"
          >
            {results.length === 0 ? (
              <div className="px-3 py-8 text-center">
                <div className="mx-auto flex size-9 items-center justify-center rounded-[8px] border border-[var(--line)] bg-[var(--panel2)]">
                  <Search className="size-4 text-[var(--faint)]" aria-hidden="true" />
                </div>
                <p className="mt-3 text-[12px] font-medium text-[var(--sub)]">
                  No results for “{query.trim()}”
                </p>
                <p className="mt-1 text-[11px] text-[var(--faint)]">
                  Try a page name, engagement, or section.
                </p>
              </div>
            ) : (
              <>
                {pageResults.length > 0 ? (
                  <div className="mb-1">
                    <p className="mono px-2.5 pb-1 pt-1.5 text-[9px] font-semibold uppercase tracking-[0.18em] text-[var(--faint)]">
                      Pages
                    </p>
                    <div className="space-y-0.5">
                      {pageResults.map(({ result, index }) => renderOption(result, index))}
                    </div>
                  </div>
                ) : null}
                {engagementResults.length > 0 ? (
                  <div className={cn(pageResults.length > 0 && "mt-1 border-t border-[var(--line)] pt-1")}>
                    <p className="mono px-2.5 pb-1 pt-1.5 text-[9px] font-semibold uppercase tracking-[0.18em] text-[var(--faint)]">
                      Engagements
                    </p>
                    <div className="space-y-0.5">
                      {engagementResults.map(({ result, index }) => renderOption(result, index))}
                    </div>
                  </div>
                ) : null}
              </>
            )}
          </div>
          <div className="flex items-center justify-between gap-2 border-t border-[var(--line)] bg-[var(--panel2)]/50 px-2.5 py-1.5 text-[10px] text-[var(--faint)]">
            <span>
              {results.length} {results.length === 1 ? "result" : "results"}
            </span>
            <span className="hidden items-center gap-3 sm:flex">
              <span className="flex items-center gap-1">
                <kbd className="flex h-4 w-4 items-center justify-center rounded-[3px] border border-[var(--line)] bg-[var(--panel3)]">
                  <ArrowUp className="size-2.5" aria-hidden="true" />
                </kbd>
                <kbd className="flex h-4 w-4 items-center justify-center rounded-[3px] border border-[var(--line)] bg-[var(--panel3)]">
                  <ArrowDown className="size-2.5" aria-hidden="true" />
                </kbd>
                navigate
              </span>
              <span className="flex items-center gap-1">
                <CornerDownLeft className="size-3" aria-hidden="true" />
                open
              </span>
              <span className="flex items-center gap-1">
                <kbd className="mono rounded-[3px] border border-[var(--line)] bg-[var(--panel3)] px-1 text-[9px]">
                  esc
                </kbd>
                close
              </span>
            </span>
          </div>
        </div>
      ) : null}
    </div>
  );
}
