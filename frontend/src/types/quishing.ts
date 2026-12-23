export interface UserProfile {
  id: number;
  email: string;
  display_name: string;
  auth_provider?: string;
  has_password?: boolean;
  avatar_url?: string | null;
  is_admin: boolean;
}

export interface AdminTransferLog {
  id: number;
  from_email: string;
  to_email: string;
  transferred_at_utc: string;
}

export interface AdminInfo {
  admin_email: string;
  registered_users_count: number;
  transfer_logs: AdminTransferLog[];
}

export interface RedirectHop {
  hop: number;
  url: string;
  registered_domain: string;
  method: string;
  status_code: number;
  location_header: string | null;
  hop_latency_ms: number;
  is_shortener: boolean;
}

export interface ScanComment {
  id: number;
  author_label: string;
  vote_snapshot: 'correct' | 'incorrect' | 'none';
  comment_text: string;
  created_at_utc: string;
}

export interface ScanResult {
  scan_id: string;
  user_id: number | null;
  created_at_utc: string;
  scan_type?: 'qr_image' | 'url_direct';
  image_url: string;
  image_sha256: string;
  decoded_ok: boolean;
  decoder_stage: string;
  raw_payload: string | null;
  payload_type: string;
  had_pandas_wrapper: boolean;
  initial_url: string | null;
  initial_domain: string;
  expansion_status: string;
  final_url: string | null;
  final_domain: string;
  redirect_count: number;
  domain_changed: boolean;
  used_get_fallback: boolean;
  redirect_chain: RedirectHop[];
  expansion_error: string | null;
  model_name: string;
  predicted_label: string;
  predicted_label_id: number | null;
  prob_benign: number | null;
  prob_phishing: number | null;
  initial_prob_phishing: number | null;
  inference_ms: number;
  user_note: string;
  votes_correct: number;
  votes_incorrect: number;
  my_vote: boolean | null;
  comments: ScanComment[];
}

export interface EvaluationStats {
  admin_email?: string;
  total_collected_scans: number;
  decoded_count: number;
  expanded_redirect_count: number;
  domain_changed_count: number;
  predicted_phishing_count: number;
  predicted_benign_count: number;
  voted_consensus_count: number;
  feedback_metrics: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    accuracy: number | null;
    precision: number | null;
    recall: number | null;
    f1: number | null;
  };
  disagreed_samples: Array<{
    scan_id: string;
    initial_url: string | null;
    final_url: string | null;
    predicted_label: string;
    prob_phishing: number | null;
    votes_correct: number;
    votes_incorrect: number;
  }>;
  model_card: {
    model_name?: string;
    train_samples?: number;
    test_samples?: number;
    test_metrics?: {
      accuracy: number;
      precision: number;
      recall: number;
      f1: number;
      roc_auc: number;
    };
  };
}
