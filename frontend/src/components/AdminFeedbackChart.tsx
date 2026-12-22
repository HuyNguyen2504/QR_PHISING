'use client';

import React from 'react';
import type { EvaluationStats } from '@/types/quishing';

interface Props {
  stats: EvaluationStats;
}

export default function AdminFeedbackChart({ stats }: Props) {
  const fm = stats.feedback_metrics;
  const totalVoted = stats.voted_consensus_count || 0;
  const totalOutcome = fm.tp + fm.tn + fm.fp + fm.fn;

  const metricBars = [
    { key: 'Accuracy', val: fm.accuracy, color: '#3b82f6' },
    { key: 'Precision', val: fm.precision, color: '#10b981' },
    { key: 'Recall', val: fm.recall, color: '#f59e0b' },
    { key: 'F1-Score', val: fm.f1, color: '#a855f7' },
  ];

  // SVG coordinate layout (responsive via viewBox)
  const svgW = 460;
  const svgH = 220;
  const padL = 42;
  const padR = 16;
  const padT = 26;
  const padB = 34;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;
  const slotW = plotW / metricBars.length;
  const barW = Math.min(48, slotW * 0.54);

  const correctCount = fm.tp + fm.tn;
  const pctCorrect = totalOutcome > 0 ? (correctCount / totalOutcome) * 100 : 0;
  const pctFp = totalOutcome > 0 ? (fm.fp / totalOutcome) * 100 : 0;
  const pctFn = totalOutcome > 0 ? (fm.fn / totalOutcome) * 100 : 0;

  return (
    <div className="kv-item" style={{ padding: 14 }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 8,
          marginBottom: 10,
        }}
      >
        <div className="kv-label" style={{ marginBottom: 0 }}>
          Biểu đồ hiệu năng theo phản hồi của người dùng
        </div>
        <span className="badge badge-muted">
          Mẫu đồng thuận: {totalVoted}
        </span>
      </div>

      {totalVoted === 0 ? (
        <div className="muted" style={{ padding: '18px 0' }}>
          Chưa có mẫu nào được vote đủ đồng thuận (khác tỷ lệ hòa 50/50). Hãy vote Đúng/Sai trên các ảnh QR để biểu đồ tự động hiển thị số liệu thực tế.
        </div>
      ) : (
        <>
          <div style={{ width: '100%', overflowX: 'auto' }}>
            <svg
              viewBox={`0 0 ${svgW} ${svgH}`}
              role="img"
              aria-label="Biểu đồ hiệu năng theo phản hồi người dùng"
              style={{ width: '100%', height: 'auto', display: 'block', maxHeight: 240 }}
            >
              {[0, 0.25, 0.5, 0.75, 1.0].map((tick) => {
                const y = padT + plotH * (1 - tick);
                return (
                  <g key={tick}>
                    <line
                      x1={padL}
                      y1={y}
                      x2={svgW - padR}
                      y2={y}
                      stroke="#263554"
                      strokeDasharray={tick === 0 ? undefined : '4 4'}
                      strokeWidth={1}
                    />
                    <text
                      x={padL - 8}
                      y={y + 4}
                      textAnchor="end"
                      fill="#93a4c3"
                      fontSize="11"
                    >
                      {Math.round(tick * 100)}%
                    </text>
                  </g>
                );
              })}

              {metricBars.map((bar, idx) => {
                const v = bar.val !== null ? Math.max(0, Math.min(1, bar.val)) : 0;
                const h = v * plotH;
                const x = padL + idx * slotW + (slotW - barW) / 2;
                const y = padT + plotH - h;
                const lbl = bar.val !== null ? `${(bar.val * 100).toFixed(1)}%` : 'N/A';
                return (
                  <g key={bar.key}>
                    <rect
                      x={x}
                      y={padT}
                      width={barW}
                      height={plotH}
                      rx={6}
                      fill="rgba(255,255,255,0.03)"
                    />
                    {bar.val !== null && (
                      <rect
                        x={x}
                        y={y}
                        width={barW}
                        height={Math.max(2, h)}
                        rx={6}
                        fill={bar.color}
                      />
                    )}
                    <text
                      x={x + barW / 2}
                      y={bar.val !== null ? Math.max(14, y - 6) : padT + plotH / 2}
                      textAnchor="middle"
                      fill="#e6edf7"
                      fontSize="12"
                      fontWeight="700"
                    >
                      {lbl}
                    </text>
                    <text
                      x={x + barW / 2}
                      y={svgH - 10}
                      textAnchor="middle"
                      fill="#93a4c3"
                      fontSize="12"
                      fontWeight="600"
                    >
                      {bar.key}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div style={{ marginTop: 10 }}>
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                fontSize: '0.8rem',
                color: 'var(--muted)',
                marginBottom: 4,
                flexWrap: 'wrap',
                gap: 6,
              }}
            >
              <span>Phân bố dự đoán so với Vote đồng thuận</span>
              <span>
                Đúng (TP+TN): <strong style={{ color: '#34d399' }}>{correctCount}</strong> • Báo nhầm FP:{' '}
                <strong style={{ color: '#fbbf24' }}>{fm.fp}</strong> • Bỏ sót FN:{' '}
                <strong style={{ color: '#f87171' }}>{fm.fn}</strong>
              </span>
            </div>
            <div
              style={{
                height: 12,
                borderRadius: 999,
                overflow: 'hidden',
                display: 'flex',
                background: '#0d1526',
                border: '1px solid var(--border)',
              }}
            >
              {pctCorrect > 0 && (
                <div
                  style={{ width: `${pctCorrect}%`, background: '#10b981' }}
                  title={`Đúng: ${correctCount}`}
                />
              )}
              {pctFp > 0 && (
                <div
                  style={{ width: `${pctFp}%`, background: '#f59e0b' }}
                  title={`Báo nhầm (FP): ${fm.fp}`}
                />
              )}
              {pctFn > 0 && (
                <div
                  style={{ width: `${pctFn}%`, background: '#ef4444' }}
                  title={`Bỏ sót (FN): ${fm.fn}`}
                />
              )}
            </div>

            <div className="cm-mini-grid">
              <div className="cm-mini-cell cm-tp">
                <span>TP (Phishing đúng)</span>
                <strong>{fm.tp}</strong>
              </div>
              <div className="cm-mini-cell cm-tn">
                <span>TN (Benign đúng)</span>
                <strong>{fm.tn}</strong>
              </div>
              <div className="cm-mini-cell cm-fp">
                <span>FP (Benign báo nhầm)</span>
                <strong>{fm.fp}</strong>
              </div>
              <div className="cm-mini-cell cm-fn">
                <span>FN (Bỏ sót Phishing)</span>
                <strong>{fm.fn}</strong>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
