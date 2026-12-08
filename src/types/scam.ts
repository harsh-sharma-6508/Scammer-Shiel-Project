export type LangCode = "en" | "hi" | "mr";

export type RiskLevel = "low" | "medium" | "high";

export interface RedFlag {
  title: string;
  detail: string;
}

export interface DetectedArtifact {
  kind: "url" | "upi" | "phone" | "urgency";
  value: string;
}

export interface CommunityIndicatorHit {
  type: "upi" | "phone" | "domain";
  displayMasked: string;
  reportCount: number;
}

export interface CheckResult {
  riskLevel: RiskLevel;
  score: number;
  verdictTitle: string;
  scamType: string;
  summary: string;
  redFlags: RedFlag[];
  nextSteps: string[];
  highlightedPhrases: string[];
  detectedArtifacts: DetectedArtifact[];
  communityHits: CommunityIndicatorHit[];
  totalCommunityReports: number;
  safeBrowsingChecked: boolean;
  safeBrowsingMatched: boolean;
  aiUsed: boolean;
  maskedCounts?: {
    otp: number;
    phone: number;
    email: number;
    number: number;
    total: number;
  };
  disclaimer: string;
}

export interface MaskingResult {
  maskedText: string;
  maskedOtpCount: number;
  maskedPhoneCount: number;
  maskedNumberCount: number;
  totalMasked: number;
}

export interface AuthUser {
  id: number;
  email: string;
  role: "reporter" | "moderator";
}

export interface StatsResponse {
  totalChecks: number;
  totalApprovedReports: number;
  totalIndicators: number;
  byScamType: Array<{ name: string; count: number }>;
  weeklyTrend: Array<{ week: string; high: number; medium: number; low: number }>;
}

export interface LibraryResponse {
  retentionPolicy: string;
  examples: Array<{
    id: string;
    category: string;
    sampleText: string;
    whyDangerous: string;
    safeRule: string;
  }>;
  quiz: Array<{
    id: string;
    question: string;
    options: string[];
    correctIndex: number;
    explanation: string;
  }>;
}
