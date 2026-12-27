import { apiRequest } from "../../lib/api-client";
import type {
  BlockedIPItem,
  BlockedIPMutationResponse,
  BlockedIPPageResponse,
  BlockedRegionItem,
  BlockedRegionsListResponse,
  BlockedRegionsMutationResponse,
} from "./types";

const basePath = "/api/v1/blocked-ips";
const regionsBasePath = "/api/v1/blocked-regions";

export async function listBlockedIPs(keyword?: string): Promise<BlockedIPItem[]> {
  const query = new URLSearchParams({
    limit: "10000",
    offset: "0",
  });
  const trimmed = keyword?.trim();
  if (trimmed) {
    query.set("keyword", trimmed);
  }
  const data = await apiRequest<BlockedIPPageResponse>(`${basePath}?${query.toString()}`);
  return Array.isArray(data.items) ? data.items : [];
}

export async function addBlockedIPs(
  items: string[],
  evictLeases = true,
): Promise<BlockedIPMutationResponse> {
  return apiRequest<BlockedIPMutationResponse>(basePath, {
    method: "POST",
    body: {
      items,
      evict_leases: evictLeases,
    },
  });
}

export async function replaceBlockedIPs(
  items: string[],
  evictLeases = true,
): Promise<BlockedIPMutationResponse> {
  return apiRequest<BlockedIPMutationResponse>(basePath, {
    method: "PUT",
    body: {
      items,
      evict_leases: evictLeases,
    },
  });
}

export async function deleteBlockedIP(entry: string): Promise<void> {
  await apiRequest<void>(`${basePath}/${encodeURIComponent(entry)}`, {
    method: "DELETE",
  });
}

export async function clearBlockedIPs(): Promise<void> {
  await apiRequest<void>(`${basePath}/actions/clear`, {
    method: "POST",
  });
}

export async function listBlockedRegions(): Promise<BlockedRegionItem[]> {
  const data = await apiRequest<BlockedRegionsListResponse>(regionsBasePath);
  return Array.isArray(data.items) ? data.items : [];
}

export async function replaceBlockedRegions(
  regions: string[],
  evictLeases = true,
): Promise<BlockedRegionsMutationResponse> {
  return apiRequest<BlockedRegionsMutationResponse>(regionsBasePath, {
    method: "PUT",
    body: {
      regions,
      evict_leases: evictLeases,
    },
  });
}
