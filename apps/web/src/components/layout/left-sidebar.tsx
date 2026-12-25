import { type Engagement } from "@/lib/api";
import { visibleNavSections } from "@/lib/layout-nav";
import { cn } from "@/lib/utils";

interface LeftSidebarProps {
  roles: readonly string[];
  activeItemId: string;
  onSelectItem: (itemId: string) => void;
  selectedEngagement: Engagement | null;
}

export function LeftSidebar({
  roles,
  activeItemId,
  onSelectItem,
  selectedEngagement,
}: LeftSidebarProps) {
  const sections = visibleNavSections(roles);

  return (
    <aside
      aria-label="Workspace navigation"
      className="flex w-[228px] shrink-0 flex-col border-r border-[var(--line)] bg-[var(--panel)]"
    >
      <div className="flex-1 overflow-y-auto py-2">
        <nav aria-label="Primary navigation">
          {sections.map((section, sectionIndex) => (
            <div
              key={section.id}
              className={cn(
                "px-2 pb-1.5",
                sectionIndex > 0 && "mt-1.5 border-t border-[var(--line)] pt-2.5",
              )}
            >
              <div className="flex items-center justify-between px-2 pb-1">
                <p className="mono text-[9.5px] font-semibold uppercase tracking-[0.2em] text-[var(--faint)]">
                  {section.label}
                </p>
                {section.requiresEngagement && selectedEngagement ? (
                  <span
                    className="size-1.5 shrink-0 rounded-full bg-[var(--red)]"
                    title="Engagement scoped"
                    aria-label="Engagement scoped"
                  />
                ) : null}
              </div>

              {section.requiresEngagement ? (
                <p className="truncate px-2 pb-1 text-[10.5px] text-[var(--sub)]">
                  {selectedEngagement?.name ?? "No engagement selected"}
                </p>
              ) : null}

              {section.groups.map((group, groupIndex) => (
                <div key={group.label ?? `group-${groupIndex}`} className="space-y-0.5">
                  {group.label ? (
                    <p className="px-2 pb-0.5 pt-2 text-[10px] font-medium text-[var(--faint)]">
                      {group.label}
                    </p>
                  ) : null}
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = item.id === activeItemId;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        aria-current={active ? "page" : undefined}
                        onClick={() => onSelectItem(item.id)}
                        className={cn(
                          "group flex w-full items-center gap-2 rounded-[6px] px-2 py-1.5 text-left text-[12px] transition-colors",
                          active
                            ? "bg-[var(--red-dim)] text-[var(--red-text)] ring-1 ring-inset ring-[var(--red-border)]"
                            : "text-[var(--sub)] hover:bg-[var(--panel2)] hover:text-[var(--text)]",
                        )}
                      >
                        <Icon
                          className={cn(
                            "size-3.5 shrink-0",
                            active
                              ? "text-[var(--red-text)]"
                              : "text-[var(--faint)] group-hover:text-[var(--sub)]",
                          )}
                          aria-hidden="true"
                        />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </div>
          ))}
        </nav>
      </div>

      <div className="border-t border-[var(--line)] px-3 py-2">
        <p className="mono text-[9.5px] uppercase tracking-[0.16em] text-[var(--faint)]">
          SEKIRA console
        </p>
      </div>
    </aside>
  );
}
