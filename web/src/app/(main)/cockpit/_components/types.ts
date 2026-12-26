// Shared cockpit payload types (mirrors server/cockpit.go JSON tags).
export type CockpitFinding = {
  id: number;
  vulnclass: string;
  name: string;
  severity: string;
  status: string;
  verified: "verified" | "unverified" | "disputed";
};

export type CockpitTimelinePoint = {
  created_at: string;
  text: string;
  worker: string;
  is_error: boolean;
};
