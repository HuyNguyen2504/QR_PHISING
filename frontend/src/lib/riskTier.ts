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

/** Smoothly interpolate RGB color aligned to exact 0%-10%-30%-50%-70%-100% risk segments. */
export function interpolateRiskColor(prob: number): string {
  const p = Math.max(0, Math.min(1, prob));
  const stops: Array<[number, [number, number, number]]> = [
    [0.0, [16, 185, 129]],   // 0%: #10b981 green
    [0.1, [34, 197, 94]],    // 10%: #22c55e emerald-green
    [0.3, [234, 179, 8]],    // 30%: #eab308 yellow
    [0.5, [249, 115, 22]],   // 50%: #f97316 orange
    [0.7, [239, 68, 68]],    // 70%: #ef4444 red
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
  { tierKey: 'very_safe', rangeLabel: '0% – 10%', shortLabel: 'Rất an toàn', dotColor: '#10b981' },
  { tierKey: 'potential', rangeLabel: '10% – 30%', shortLabel: 'Tiềm ẩn', dotColor: '#84cc16' },
  { tierKey: 'high_caution', rangeLabel: '30% – 50%', shortLabel: 'Nguy cơ cao', dotColor: '#eab308' },
  { tierKey: 'malicious', rangeLabel: '50% – 70%', shortLabel: 'Độc hại', dotColor: '#f97316' },
  { tierKey: 'critical', rangeLabel: '70% – 100%', shortLabel: 'Cực kỳ nguy hiểm', dotColor: '#ef4444' },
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
      advice: 'Chỉ phân loại rủi ro đối với mã QR chứa đường dẫn HTTP/HTTPS hợp lệ.',
      color: '#f59e0b',
      textColor: '#fde68a',
      bg: 'rgba(245, 158, 11, 0.14)',
      border: '#f59e0b',
      badgeTextColor: '#1f1400',
    };
  }

  const pct = probPhishing * 100;
  const smoothColor = interpolateRiskColor(probPhishing);

  if (pct < 10) {
    return {
      tierKey: 'very_safe',
      rangeLabel: '0% – 10%',
      headline: 'RẤT AN TOÀN',
      advice: 'Liên kết có mức độ rủi ro rất thấp (0% – 10%), an toàn để truy cập.',
      color: smoothColor,
      textColor: '#6ee7b7',
      bg: 'rgba(16, 185, 129, 0.15)',
      border: '#10b981',
      badgeTextColor: '#052e16',
    };
  }

  if (pct < 30) {
    return {
      tierKey: 'potential',
      rangeLabel: '10% – 30%',
      headline: 'CÓ NGUY CƠ TIỀM ẨN',
      advice:
        'Mức độ rủi ro 10% – 30%: Đường link tương đối an toàn nhưng vẫn có dấu hiệu nhẹ cần lưu ý, hãy kiểm tra kỹ tên miền trước khi mở.',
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
      rangeLabel: '30% – 50%',
      headline: 'NGUY CƠ ĐƯỜNG LINK ĐỘC HẠI CAO',
      advice:
        'Mức độ rủi ro 30% – 50%: Nguy cơ đường link độc hại cao, CHỈ ẤN KHI BẠN ĐÃ CHẮC CHẮN đây là nguồn đáng tin cậy.',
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
      headline: 'ĐƯỜNG LINK ĐỘC HẠI',
      advice:
        'Cảnh báo 50% – 70%: Đường link mang nhiều đặc trưng độc hại / giả mạo, khuyến nghị KHÔNG truy cập.',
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
    headline: 'CỰC KỲ NGUY HIỂM — ĐƯỜNG LINK LỪA ĐẢO',
    advice:
      'Cảnh báo mức đỏ (70% – 100%): Đường link độc hại / lừa đảo mức độ nghiêm trọng, TUYỆT ĐỐI KHÔNG TRUY CẬP hoặc cung cấp thông tin cá nhân.',
    color: smoothColor,
    textColor: '#fca5a5',
    bg: 'rgba(239, 68, 68, 0.2)',
    border: '#ef4444',
    badgeTextColor: '#ffffff',
  };
}
