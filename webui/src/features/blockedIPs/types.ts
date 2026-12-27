export type BlockedIPItem = {
  entry: string;
  is_cidr: boolean;
  matched_node_count: number;
};

export type BlockedIPPageResponse = {
  items: BlockedIPItem[];
  total: number;
  limit: number;
  offset: number;
};

export type BlockedIPMutationResponse = {
  added?: string[];
  total: number;
  evicted_leases: number;
};

export type BlockedRegionItem = {
  region: string;
  matched_node_count: number;
};

export type BlockedRegionsListResponse = {
  items: BlockedRegionItem[];
  total: number;
};

export type BlockedRegionsMutationResponse = {
  regions: string[];
  total: number;
  evicted_leases: number;
};
