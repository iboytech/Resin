import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { createColumnHelper } from "@tanstack/react-table";
import { FileEdit, Globe, Plus, RefreshCw, Search, ShieldBan, Trash2, X } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Card } from "../../components/ui/Card";
import { DataTable } from "../../components/ui/DataTable";
import { Input } from "../../components/ui/Input";
import { Select } from "../../components/ui/Select";
import { Switch } from "../../components/ui/Switch";
import { Textarea } from "../../components/ui/Textarea";
import { ToastContainer } from "../../components/ui/Toast";
import { useToast } from "../../hooks/useToast";
import { useI18n } from "../../i18n";
import { formatApiErrorMessage } from "../../lib/error-message";
import { getAllRegions, getRegionName } from "../nodes/regions";
import {
  addBlockedIPs,
  clearBlockedIPs,
  deleteBlockedIP,
  listBlockedIPs,
  listBlockedRegions,
  replaceBlockedIPs,
  replaceBlockedRegions,
} from "./api";
import type { BlockedIPItem, BlockedRegionItem } from "./types";

const EMPTY_ITEMS: BlockedIPItem[] = [];
const EMPTY_REGIONS: BlockedRegionItem[] = [];

const COMMON_HIGH_RISK_REGIONS = ["kp", "ru", "ir", "by", "cu", "sy", "cn"] as const;

function parseIPList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((line) => line.replace(/#.*$/, "").trim())
    .filter(Boolean);
}

export function BlockedIPsPage() {
  const { t } = useI18n();
  const [search, setSearch] = useState("");
  const [quickInput, setQuickInput] = useState("");
  const [evictLeases, setEvictLeases] = useState(true);
  const [bulkModalOpen, setBulkModalOpen] = useState(false);
  const [bulkText, setBulkText] = useState("");

  const [selectedRegions, setSelectedRegions] = useState<string[]>([]);
  const [regionPickerCode, setRegionPickerCode] = useState("");
  const [regionEvictLeases, setRegionEvictLeases] = useState(true);
  const [regionDirty, setRegionDirty] = useState(false);

  const { toasts, showToast, dismissToast } = useToast();
  const queryClient = useQueryClient();

  const allRegions = useMemo(() => getAllRegions(), []);

  const listQuery = useQuery({
    queryKey: ["blocked-ips", search],
    queryFn: () => listBlockedIPs(search),
    refetchInterval: 30_000,
  });

  const regionsQuery = useQuery({
    queryKey: ["blocked-regions"],
    queryFn: () => listBlockedRegions(),
    refetchInterval: 30_000,
  });

  const items = listQuery.data ?? EMPTY_ITEMS;
  const serverRegions = regionsQuery.data ?? EMPTY_REGIONS;

  const regionMatchCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of serverRegions) {
      map.set(item.region.toLowerCase(), item.matched_node_count);
    }
    return map;
  }, [serverRegions]);

  useEffect(() => {
    if (!regionDirty && regionsQuery.data) {
      setSelectedRegions(regionsQuery.data.map((r) => r.region.toLowerCase()));
    }
  }, [regionsQuery.data, regionDirty]);

  const invalidateAll = useCallback(async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["blocked-ips"] }),
      queryClient.invalidateQueries({ queryKey: ["blocked-regions"] }),
      queryClient.invalidateQueries({ queryKey: ["platforms"] }),
    ]);
  }, [queryClient]);

  const saveRegionsMutation = useMutation({
    mutationFn: async () => replaceBlockedRegions(selectedRegions, regionEvictLeases),
    onSuccess: async (resp) => {
      setRegionDirty(false);
      await invalidateAll();
      showToast(
        "success",
        t("地区黑名单已更新（共 {{total}} 个，释放 {{evicted}} 条租约）", {
          total: resp.total,
          evicted: resp.evicted_leases,
        }),
      );
    },
    onError: (error) => {
      showToast("error", formatApiErrorMessage(error, t));
    },
  });

  const addMutation = useMutation({
    mutationFn: async () => {
      const parsed = parseIPList(quickInput);
      if (parsed.length === 0) {
        throw new Error("请输入至少一个 IP 或 CIDR");
      }
      return addBlockedIPs(parsed, evictLeases);
    },
    onSuccess: async (resp) => {
      await invalidateAll();
      setQuickInput("");
      const addedCount = resp.added?.length ?? 0;
      showToast(
        "success",
        t("已添加 {{added}} 条黑名单（共 {{total}} 条，释放 {{evicted}} 条租约）", {
          added: addedCount,
          total: resp.total,
          evicted: resp.evicted_leases,
        }),
      );
    },
    onError: (error) => {
      showToast("error", formatApiErrorMessage(error, t));
    },
  });

  const replaceMutation = useMutation({
    mutationFn: async () => {
      const parsed = parseIPList(bulkText);
      return replaceBlockedIPs(parsed, evictLeases);
    },
    onSuccess: async (resp) => {
      await invalidateAll();
      setBulkModalOpen(false);
      showToast(
        "success",
        t("黑名单已更新（共 {{total}} 条，释放 {{evicted}} 条租约）", {
          total: resp.total,
          evicted: resp.evicted_leases,
        }),
      );
    },
    onError: (error) => {
      showToast("error", formatApiErrorMessage(error, t));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: async (entry: string) => {
      await deleteBlockedIP(entry);
      return entry;
    },
    onSuccess: async (entry) => {
      await invalidateAll();
      showToast("success", t("已移出黑名单：{{entry}}", { entry }));
    },
    onError: (error) => {
      showToast("error", formatApiErrorMessage(error, t));
    },
  });

  const clearMutation = useMutation({
    mutationFn: async () => {
      await clearBlockedIPs();
    },
    onSuccess: async () => {
      await invalidateAll();
      showToast("success", t("黑名单已清空"));
    },
    onError: (error) => {
      showToast("error", formatApiErrorMessage(error, t));
    },
  });

  const toggleRegion = (code: string) => {
    const lower = code.toLowerCase();
    setRegionDirty(true);
    setSelectedRegions((prev) =>
      prev.includes(lower) ? prev.filter((item) => item !== lower) : [...prev, lower].sort(),
    );
  };

  const addRegionFromPicker = () => {
    const lower = regionPickerCode.trim().toLowerCase();
    if (!lower) {
      return;
    }
    if (!selectedRegions.includes(lower)) {
      setRegionDirty(true);
      setSelectedRegions((prev) => [...prev, lower].sort());
    }
    setRegionPickerCode("");
  };

  const formatRegionLabel = (code: string) => {
    const upper = code.toUpperCase();
    const name = getRegionName(upper);
    return name ? `${upper} (${name})` : upper;
  };

  const handleQuickSubmit = (e: FormEvent) => {
    e.preventDefault();
    addMutation.mutate();
  };

  const handleOpenBulkModal = () => {
    setBulkText(items.map((item) => item.entry).join("\n"));
    setBulkModalOpen(true);
  };

  const handleClearAll = () => {
    if (!items.length) {
      return;
    }
    if (!window.confirm(t("确认清空全部黑名单 IP 吗？"))) {
      return;
    }
    clearMutation.mutate();
  };

  const columns = useMemo(() => {
    const columnHelper = createColumnHelper<BlockedIPItem>();
    return [
      columnHelper.accessor("entry", {
        header: () => t("出口 IP / CIDR"),
        cell: (info) => <code style={{ fontWeight: 600 }}>{info.getValue()}</code>,
      }),
      columnHelper.accessor("is_cidr", {
        header: () => t("类型"),
        cell: (info) => (
          <Badge variant={info.getValue() ? "warning" : "neutral"}>
            {info.getValue() ? "CIDR" : "IP"}
          </Badge>
        ),
      }),
      columnHelper.accessor("matched_node_count", {
        header: () => t("当前命中节点"),
        cell: (info) => {
          const count = info.getValue();
          return (
            <Badge variant={count > 0 ? "danger" : "neutral"}>
              {count}
            </Badge>
          );
        },
      }),
      columnHelper.display({
        id: "actions",
        header: () => t("操作"),
        cell: (info) => {
          const entry = info.row.original.entry;
          return (
            <Button
              size="sm"
              variant="danger"
              disabled={deleteMutation.isPending}
              onClick={() => deleteMutation.mutate(entry)}
            >
              <Trash2 size={14} />
              <span>{t("移出")}</span>
            </Button>
          );
        },
      }),
    ];
  }, [t, deleteMutation]);

  return (
    <div className="page-stack">
      <div className="page-header">
        <div>
          <h1 className="page-title">{t("黑名单配置")}</h1>
          <p className="page-subtitle">
            {t("全局黑名单配置：支持按出口 IP / CIDR 及国家/地区全局屏蔽节点，对所有平台立即生效。")}
          </p>
        </div>
        <div className="toolbar-actions">
          <Button
            variant="secondary"
            onClick={() => {
              void listQuery.refetch();
              void regionsQuery.refetch();
            }}
            disabled={listQuery.isFetching || regionsQuery.isFetching}
          >
            <RefreshCw size={15} />
            <span>{t("刷新")}</span>
          </Button>
        </div>
      </div>

      {/* 卡片一：全局地区黑名单 */}
      <Card>
        <div className="page-stack" style={{ gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Globe size={16} />
                <strong>{t("全局地区黑名单")}</strong>
                <Badge variant={selectedRegions.length > 0 ? "danger" : "neutral"}>
                  {selectedRegions.length}
                </Badge>
              </div>
              <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
                {t("按国家/地区代码全局屏蔽出口节点（如朝鲜 KP、俄罗斯 RU、伊朗 IR），对所有平台生效。")}
              </p>
            </div>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <Switch
                checked={regionEvictLeases}
                onChange={(e) => setRegionEvictLeases(e.target.checked)}
              />
              <span>{t("同时释放已绑定租约")}</span>
            </label>
          </div>

          <div>
            <div className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
              {t("常用高风险地区快捷选择")}
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {COMMON_HIGH_RISK_REGIONS.map((code) => {
                const active = selectedRegions.includes(code);
                return (
                  <Button
                    key={code}
                    type="button"
                    size="sm"
                    variant={active ? "danger" : "secondary"}
                    onClick={() => toggleRegion(code)}
                  >
                    <span>{formatRegionLabel(code)}</span>
                  </Button>
                );
              })}
            </div>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
            <Select
              style={{ flex: "1 1 240px", maxWidth: 360 }}
              value={regionPickerCode}
              onChange={(e) => setRegionPickerCode(e.target.value)}
            >
              <option value="">{t("选择要拉黑的国家/地区")}</option>
              {allRegions.map((opt) => (
                <option key={opt.code} value={opt.code.toLowerCase()}>
                  {opt.name}
                </option>
              ))}
            </Select>
            <Button
              type="button"
              variant="secondary"
              disabled={!regionPickerCode}
              onClick={addRegionFromPicker}
            >
              <Plus size={14} />
              <span>{t("添加其他国家 / 地区")}</span>
            </Button>
          </div>

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", minHeight: 28 }}>
            {selectedRegions.length === 0 ? (
              <span className="muted" style={{ fontSize: 13 }}>{t("暂无地区黑名单")}</span>
            ) : (
              selectedRegions.map((code) => {
                const matched = regionMatchCounts.get(code) ?? 0;
                return (
                  <Badge
                    key={code}
                    variant="danger"
                    style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "4px 8px" }}
                  >
                    <span>{formatRegionLabel(code)}</span>
                    {matched > 0 ? <span style={{ opacity: 0.85 }}>({matched})</span> : null}
                    <button
                      type="button"
                      onClick={() => toggleRegion(code)}
                      aria-label={t("移出")}
                      style={{
                        border: "none",
                        background: "transparent",
                        color: "inherit",
                        cursor: "pointer",
                        padding: 0,
                        display: "inline-flex",
                        alignItems: "center",
                      }}
                    >
                      <X size={12} />
                    </button>
                  </Badge>
                );
              })
            )}
          </div>

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            {selectedRegions.length > 0 ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setRegionDirty(true);
                  setSelectedRegions([]);
                }}
              >
                {t("清空")}
              </Button>
            ) : null}
            <Button
              type="button"
              disabled={saveRegionsMutation.isPending}
              onClick={() => saveRegionsMutation.mutate()}
            >
              {saveRegionsMutation.isPending ? t("保存中...") : t("保存地区黑名单")}
            </Button>
          </div>
        </div>
      </Card>

      {/* 卡片二：全局出口 IP / CIDR 黑名单 */}
      <Card>
        <div className="page-stack" style={{ gap: 14 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <ShieldBan size={16} />
                <strong>{t("全局出口 IP / CIDR 黑名单")}</strong>
                <Badge variant={items.length > 0 ? "danger" : "neutral"}>{items.length}</Badge>
              </div>
              <p className="muted" style={{ margin: "4px 0 0", fontSize: 13 }}>
                {t("按真实出口 IP 或 CIDR 全局屏蔽节点，对所有平台立即生效，支持热加载 blocked-ips.txt。")}
              </p>
            </div>
            <div className="toolbar-actions">
              <Button variant="secondary" size="sm" onClick={handleOpenBulkModal}>
                <FileEdit size={14} />
                <span>{t("批量编辑")}</span>
              </Button>
              <Button
                variant="danger"
                size="sm"
                onClick={handleClearAll}
                disabled={!items.length || clearMutation.isPending}
              >
                <Trash2 size={14} />
                <span>{t("清空")}</span>
              </Button>
            </div>
          </div>

          <form onSubmit={handleQuickSubmit} className="page-stack" style={{ gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
              <span className="muted" style={{ fontSize: 13 }}>{t("快速拉黑出口 IP")}</span>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                <Switch checked={evictLeases} onChange={(e) => setEvictLeases(e.target.checked)} />
                <span>{t("同时释放已绑定租约")}</span>
              </label>
            </div>

            <Textarea
              rows={3}
              value={quickInput}
              onChange={(e) => setQuickInput(e.target.value)}
              placeholder={t("输入一个或多个 IP / CIDR（每行或逗号分隔），例如：\n1.2.3.4\n203.0.113.0/24")}
            />

            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <Button type="submit" disabled={addMutation.isPending || !quickInput.trim()}>
                <Plus size={15} />
                <span>{addMutation.isPending ? t("提交中...") : t("加入黑名单")}</span>
              </Button>
            </div>
          </form>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div style={{ position: "relative", minWidth: 240, flex: "0 1 320px" }}>
              <Search size={15} style={{ position: "absolute", left: 10, top: "50%", transform: "translateY(-50%)", opacity: 0.6 }} />
              <Input
                style={{ paddingLeft: 32 }}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("搜索黑名单 IP / CIDR")}
              />
            </div>
            <span className="muted" style={{ fontSize: 13 }}>
              {t("共 {{count}} 条", { count: items.length })}
            </span>
          </div>

          {items.length > 0 ? (
            <DataTable
              data={items}
              columns={columns}
              getRowId={(row) => row.entry}
            />
          ) : (
            <p className="muted" style={{ textAlign: "center", padding: "24px 0" }}>
              {listQuery.isLoading ? t("加载中...") : t("暂无黑名单 IP")}
            </p>
          )}
        </div>
      </Card>

      {bulkModalOpen ? (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="modal-card" style={{ maxWidth: 560, width: "100%" }}>
            <div className="modal-header">
              <h3>{t("批量编辑 IP 黑名单")}</h3>
              <Button variant="ghost" size="sm" onClick={() => setBulkModalOpen(false)} aria-label={t("关闭")}>
                <X size={16} />
              </Button>
            </div>
            <div className="modal-body page-stack" style={{ gap: 12 }}>
              <p className="muted" style={{ fontSize: 13 }}>
                {t("每行一个 IP 或 CIDR，保存后将整份覆盖当前黑名单并重建所有平台路由视图。")}
              </p>
              <Textarea
                rows={12}
                value={bulkText}
                onChange={(e) => setBulkText(e.target.value)}
                placeholder={"1.2.3.4\n203.0.113.0/24"}
              />
            </div>
            <div className="modal-footer">
              <Button variant="secondary" onClick={() => setBulkModalOpen(false)}>
                {t("取消")}
              </Button>
              <Button onClick={() => replaceMutation.mutate()} disabled={replaceMutation.isPending}>
                {replaceMutation.isPending ? t("保存中...") : t("覆盖保存")}
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}
