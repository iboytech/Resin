export type IPLookupSiteId = "off" | "ipfinal" | "ippure" | "netcoffee";

export type IPLookupSiteOption = {
  id: Exclude<IPLookupSiteId, "off">;
  label: string;
  buildUrl: (ip: string) => string;
};

export const IP_LOOKUP_SITES: readonly IPLookupSiteOption[] = [
  {
    id: "ipfinal",
    label: "ipfinal.com",
    buildUrl: (ip) => `https://ipfinal.com/ip?q=${encodeURIComponent(ip)}`,
  },
  {
    id: "ippure",
    label: "ippure.com",
    buildUrl: (ip) => `https://ippure.com/?ip=${encodeURIComponent(ip)}`,
  },
  {
    id: "netcoffee",
    label: "ip.net.coffee",
    buildUrl: (ip) => `https://ip.net.coffee/ip/${encodeURIComponent(ip)}`,
  },
];

export function buildIPLookupUrl(site: string | undefined, ip: string): string | null {
  const cleanIP = ip.trim();
  if (!cleanIP || cleanIP.includes("/")) {
    return null;
  }
  const effective = (site ?? "ipfinal").trim().toLowerCase();
  if (effective === "off") {
    return null;
  }
  const found = IP_LOOKUP_SITES.find((item) => item.id === effective);
  return found ? found.buildUrl(cleanIP) : null;
}

export function getIPLookupLabel(site: string | undefined): string {
  const effective = (site ?? "ipfinal").trim().toLowerCase();
  const found = IP_LOOKUP_SITES.find((item) => item.id === effective);
  return found ? found.label : "";
}
