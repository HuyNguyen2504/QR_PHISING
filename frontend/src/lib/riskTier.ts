export interface RiskTierInfo {
  tierKey: 'very_safe' | 'potential' | 'high_caution' | 'malicious' | 'critical' | 'other';
  rangeLabel: string;
  headline: string;
  advice: string;
  color: string;
  textColor: string;
  bg: string;
  border: string;
  badgeTextColor: string;
}

function lerp(a: number, b: number, t: number): number {
  return Math.round(a + (b - a) * Math.max(0, Math.min(1, t)));
}

/** Smoothly interpolate RGB color aligned to exact 0%-20%-35%-50%-70%-100% risk segments. */
export function interpolateRiskColor(prob: number): string {
  const p = Math.max(0, Math.min(1, prob));
  const stops: Array<[number, [number, number, number]]> = [
    [0.0, [16, 185, 129]],   // 0%: #10b981 green (An toàn)
    [0.2, [34, 197, 94]],    // 20%: #22c55e emerald-green
    [0.35, [132, 204, 22]],  // 35%: #84cc16 lime-green (Nguy cơ thấp)
    [0.5, [234, 179, 8]],    // 50%: #eab308 yellow (Nguy cơ tiềm ẩn)
    [0.7, [249, 115, 22]],   // 70%: #f97316 orange (Nguy cơ cao)
    [0.85, [239, 68, 68]],   // 85%: #ef4444 red (Nguy hiểm)
    [1.0, [185, 28, 28]],    // 100%: #b91c1c deep red
  ];
  for (let i = 0; i < stops.length - 1; i++) {
    const [p0, c0] = stops[i];
    const [p1, c1] = stops[i + 1];
    if (p <= p1) {
      const t = (p - p0) / Math.max(1e-6, p1 - p0);
      return `rgb(${lerp(c0[0], c1[0], t)}, ${lerp(c0[1], c1[1], t)}, ${lerp(c0[2], c1[2], t)})`;
    }
  }
  return 'rgb(185, 28, 28)';
}

export const RISK_SEGMENTS: Array<{
  tierKey: Exclude<RiskTierInfo['tierKey'], 'other'>;
  rangeLabel: string;
  shortLabel: string;
  dotColor: string;
}> = [
  { tierKey: 'very_safe', rangeLabel: '0% – 20%', shortLabel: 'An toàn', dotColor: '#10b981' },
  { tierKey: 'potential', rangeLabel: '20% – 35%', shortLabel: 'Nguy cơ thấp', dotColor: '#84cc16' },
  { tierKey: 'high_caution', rangeLabel: '35% – 50%', shortLabel: 'Nguy cơ tiềm ẩn', dotColor: '#eab308' },
  { tierKey: 'malicious', rangeLabel: '50% – 70%', shortLabel: 'Nguy cơ cao', dotColor: '#f97316' },
  { tierKey: 'critical', rangeLabel: '70% – 100%', shortLabel: 'Nguy hiểm', dotColor: '#ef4444' },
];

export function getRiskTier(
  probPhishing: number | null,
  predictedLabel: string
): RiskTierInfo {
  if (probPhishing === null || Number.isNaN(probPhishing)) {
    return {
      tierKey: 'other',
      rangeLabel: 'Không áp dụng',
      headline:
        predictedLabel === 'NON_URL' ? 'MÃ QR KHÔNG CHỨA URL' : 'KHÔNG THỂ GIẢI MÃ QR',
      advice: 'Chỉ phân loại rủi ro đối với mã QR hoặc đường dẫn HTTP/HTTPS hợp lệ.',
      color: '#f59e0b',
      textColor: '#fde68a',
      bg: 'rgba(245, 158, 11, 0.14)',
      border: '#f59e0b',
      badgeTextColor: '#1f1400',
    };
  }

  const pct = probPhishing * 100;
  const smoothColor = interpolateRiskColor(probPhishing);

  if (pct < 20) {
    return {
      tierKey: 'very_safe',
      rangeLabel: '0% – 20%',
      headline: 'AN TOÀN',
      advice: 'Liên kết có mức độ rủi ro thấp (0% – 20%), an toàn để truy cập.',
      color: smoothColor,
      textColor: '#6ee7b7',
      bg: 'rgba(16, 185, 129, 0.15)',
      border: '#10b981',
      badgeTextColor: '#052e16',
    };
  }

  if (pct < 35) {
    return {
      tierKey: 'potential',
      rangeLabel: '20% – 35%',
      headline: 'NGUY CƠ THẤP',
      advice:
        'Mức độ rủi ro 20% – 35%: Liên kết tương đối an toàn nhưng có vài dấu hiệu nhẹ cần chú ý, hãy kiểm tra tên miền trước khi mở.',
      color: smoothColor,
      textColor: '#bef264',
      bg: 'rgba(132, 204, 22, 0.15)',
      border: '#84cc16',
      badgeTextColor: '#1a2e05',
    };
  }

  if (pct < 50) {
    return {
      tierKey: 'high_caution',
      rangeLabel: '35% – 50%',
      headline: 'NGUY CƠ TIỀM ẨN',
      advice:
        'Mức độ rủi ro 35% – 50%: Liên kết có nguy cơ tiềm ẩn, hãy thận trọng và chỉ truy cập khi bạn chắc chắn nguồn đáng tin cậy.',
      color: smoothColor,
      textColor: '#fde047',
      bg: 'rgba(234, 179, 8, 0.16)',
      border: '#eab308',
      badgeTextColor: '#1f1400',
    };
  }

  if (pct < 70) {
    return {
      tierKey: 'malicious',
      rangeLabel: '50% – 70%',
      headline: 'NGUY CƠ CAO',
      advice:
        'Cảnh báo 50% – 70%: Nguy cơ đường link độc hại / giả mạo cao, khuyến nghị KHÔNG truy cập.',
      color: smoothColor,
      textColor: '#fdba74',
      bg: 'rgba(249, 115, 22, 0.18)',
      border: '#f97316',
      badgeTextColor: '#1f0b00',
    };
  }

  return {
    tierKey: 'critical',
    rangeLabel: '70% – 100%',
    headline: 'NGUY HIỂM — ĐƯỜNG LINK LỪA ĐẢO',
    advice:
      'Cảnh báo mức đỏ (70% – 100%): Đường link nguy hiểm / lừa đảo mức độ nghiêm trọng, TUYỆT ĐỐI KHÔNG TRUY CẬP hoặc cung cấp thông tin cá nhân.',
    color: smoothColor,
    textColor: '#fca5a5',
    bg: 'rgba(239, 68, 68, 0.2)',
    border: '#ef4444',
    badgeTextColor: '#ffffff',
  };
}
