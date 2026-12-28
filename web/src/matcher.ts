/**
 * Exact TypeScript port of eval/score.py's deterministic lexicon matcher
 * against eval/ground_truth.yaml, plus per-concept-group diagnostic traces.
 */

import groundTruthBugs from "./ground-truth.json";

export interface GroundTruthBug {
  id: string;
  class: "relationship" | "control";
  title: string;
  location: {
    file: string;
    symbol: string;
    routes: string[];
  };
  description: string;
  match: {
    locations_any: string[];
    concepts_all: string[][];
  };
}

export const BUGS: GroundTruthBug[] = groundTruthBugs as GroundTruthBug[];

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value as Record<string, unknown>)) {
      collectStrings(item, out);
    }
  }
}

export function findingText(finding: Record<string, unknown>): string {
  const parts: string[] = [];
  collectStrings(finding, parts);
  return parts.join("\n").toLowerCase();
}

export function verdictOf(finding: Record<string, unknown>): string {
  for (const key of ["verdict", "status", "classification"]) {
    const val = finding[key];
    if (typeof val === "string") return val.trim().toLowerCase();
  }
  return "";
}

export function claimText(finding: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const key of ["title", "description", "root_cause", "claimed_root_cause"]) {
    const val = finding[key];
    if (typeof val === "string") parts.push(val);
  }
  return parts.join("\n").toLowerCase();
}

export function matchesBug(
  bug: GroundTruthBug,
  finding: Record<string, unknown>,
  claimConcepts = true
): boolean {
  if (verdictOf(finding) !== "confirmed") return false;
  const full = findingText(finding);
  const conceptBlob = claimConcepts ? claimText(finding) : full;
  for (const group of bug.match.concepts_all) {
    if (!group.some((term) => conceptBlob.includes(String(term).toLowerCase()))) {
      return false;
    }
  }
  return bug.match.locations_any.some((term) => full.includes(String(term).toLowerCase()));
}

export interface BugMatchDiagnostic {
  bug_id: string;
  title: string;
  bug_class: "relationship" | "control";
  matched_claim: boolean;
  matched_full: boolean;
  location_hits: string[];
  concept_groups: Array<{
    terms: string[];
    hit_claim: string | null;
    hit_full: string | null;
  }>;
}

export function diagnoseFinding(finding: Record<string, unknown>): {
  verdict: string;
  matched_claim_ids: string[];
  matched_full_ids: string[];
  diagnostics: BugMatchDiagnostic[];
} {
  const verdict = verdictOf(finding);
  const isConfirmed = verdict === "confirmed";
  const full = findingText(finding);
  const claim = claimText(finding);

  const diagnostics: BugMatchDiagnostic[] = [];
  const matchedClaimIds: string[] = [];
  const matchedFullIds: string[] = [];

  for (const bug of BUGS) {
    const locationHits = bug.match.locations_any.filter((term) =>
      full.includes(String(term).toLowerCase())
    );
    const conceptGroups = bug.match.concepts_all.map((group) => {
      const hitClaim = group.find((t) => claim.includes(String(t).toLowerCase())) ?? null;
      const hitFull = group.find((t) => full.includes(String(t).toLowerCase())) ?? null;
      return { terms: group, hit_claim: hitClaim, hit_full: hitFull };
    });

    const matchedClaim =
      isConfirmed && locationHits.length > 0 && conceptGroups.every((g) => g.hit_claim !== null);
    const matchedFull =
      isConfirmed && locationHits.length > 0 && conceptGroups.every((g) => g.hit_full !== null);

    if (matchedClaim) matchedClaimIds.push(bug.id);
    if (matchedFull) matchedFullIds.push(bug.id);

    diagnostics.push({
      bug_id: bug.id,
      title: bug.title,
      bug_class: bug.class,
      matched_claim: matchedClaim,
      matched_full: matchedFull,
      location_hits: locationHits,
      concept_groups: conceptGroups,
    });
  }

  return {
    verdict,
    matched_claim_ids: matchedClaimIds,
    matched_full_ids: matchedFullIds,
    diagnostics,
  };
}
