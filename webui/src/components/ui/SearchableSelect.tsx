import { Check, ChevronDown, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";

export type SearchableSelectOption = {
  value: string;
  label: string;
  keywords?: string;
};

type SearchableSelectProps = {
  id?: string;
  value: string;
  options: SearchableSelectOption[];
  placeholder?: string;
  searchPlaceholder?: string;
  emptyText?: string;
  allowClear?: boolean;
  clearLabel?: string;
  disabled?: boolean;
  style?: CSSProperties;
  onChange: (value: string) => void;
};

export function SearchableSelect({
  id,
  value,
  options,
  placeholder = "请选择",
  searchPlaceholder = "输入关键词搜索...",
  emptyText = "无匹配项",
  allowClear = false,
  clearLabel,
  disabled = false,
  style,
  onChange,
}: SearchableSelectProps) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const containerRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const selectedOption = useMemo(
    () => options.find((opt) => opt.value === value),
    [options, value],
  );

  const filteredOptions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return options;
    }
    return options.filter((opt) => {
      if (opt.label.toLowerCase().includes(q)) return true;
      if (opt.value.toLowerCase().includes(q)) return true;
      if (opt.keywords && opt.keywords.toLowerCase().includes(q)) return true;
      return false;
    });
  }, [options, query]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      return;
    }
    const timer = window.setTimeout(() => inputRef.current?.focus(), 0);
    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  return (
    <div ref={containerRef} style={{ position: "relative", width: "100%", ...style }}>
      <button
        id={id}
        type="button"
        disabled={disabled}
        className="ui-input"
        onClick={() => setOpen((prev) => !prev)}
        style={{
          width: "100%",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
          textAlign: "left",
          cursor: disabled ? "not-allowed" : "pointer",
        }}
      >
        <span
          style={{
            overflow: "hidden",
            textOverflow: "ellipsis",
            whiteSpace: "nowrap",
            color: selectedOption ? "inherit" : "var(--text-muted)",
          }}
        >
          {selectedOption ? selectedOption.label : placeholder}
        </span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 4, flexShrink: 0, opacity: 0.65 }}>
          {allowClear && value ? (
            <span
              role="button"
              tabIndex={-1}
              aria-label={clearLabel || "清空"}
              onClick={(e) => {
                e.stopPropagation();
                onChange("");
                setOpen(false);
              }}
              style={{ display: "inline-flex", alignItems: "center", padding: 2 }}
            >
              <X size={13} />
            </span>
          ) : null}
          <ChevronDown size={14} style={{ transform: open ? "rotate(180deg)" : undefined, transition: "transform 0.15s" }} />
        </span>
      </button>

      {open ? (
        <div
          style={{
            position: "absolute",
            top: "calc(100% + 4px)",
            left: 0,
            right: 0,
            zIndex: 60,
            background: "var(--surface-solid, #ffffff)",
            border: "1px solid var(--border-subtle, #dce3ef)",
            borderRadius: 12,
            boxShadow: "0 12px 28px rgba(15, 23, 42, 0.14)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              position: "relative",
              padding: 8,
              borderBottom: "1px solid var(--border-subtle, #e6ecf5)",
            }}
          >
            <Search
              size={14}
              style={{
                position: "absolute",
                left: 18,
                top: "50%",
                transform: "translateY(-50%)",
                opacity: 0.55,
                pointerEvents: "none",
              }}
            />
            <input
              ref={inputRef}
              type="text"
              className="ui-input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={searchPlaceholder}
              style={{ width: "100%", paddingLeft: 30, height: 34, fontSize: 13 }}
            />
          </div>

          <div style={{ maxHeight: 260, overflowY: "auto", padding: 4 }}>
            {allowClear ? (
              <button
                type="button"
                onClick={() => {
                  onChange("");
                  setOpen(false);
                }}
                style={{
                  width: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  padding: "7px 10px",
                  border: "none",
                  borderRadius: 8,
                  background: value === "" ? "rgba(37, 99, 235, 0.1)" : "transparent",
                  color: "inherit",
                  fontSize: 13,
                  textAlign: "left",
                  cursor: "pointer",
                }}
              >
                <span>{clearLabel || placeholder}</span>
                {value === "" ? <Check size={14} style={{ color: "var(--accent, #2563eb)", flexShrink: 0 }} /> : null}
              </button>
            ) : null}

            {filteredOptions.length === 0 ? (
              <div style={{ padding: "12px 10px", textAlign: "center", fontSize: 12, color: "var(--text-muted)" }}>
                {emptyText}
              </div>
            ) : (
              filteredOptions.map((opt) => {
                const isSelected = opt.value === value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => {
                      onChange(opt.value);
                      setOpen(false);
                    }}
                    style={{
                      width: "100%",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 8,
                      padding: "7px 10px",
                      border: "none",
                      borderRadius: 8,
                      background: isSelected ? "rgba(37, 99, 235, 0.1)" : "transparent",
                      color: "inherit",
                      fontSize: 13,
                      textAlign: "left",
                      cursor: "pointer",
                    }}
                  >
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {opt.label}
                    </span>
                    {isSelected ? <Check size={14} style={{ color: "var(--accent, #2563eb)", flexShrink: 0 }} /> : null}
                  </button>
                );
              })
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
