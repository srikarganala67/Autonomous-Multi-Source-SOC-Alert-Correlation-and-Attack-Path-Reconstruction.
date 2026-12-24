import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AlertTriangle } from 'lucide-react';
import type { CorrelationMetrics, RealCicidsMlMetrics } from '../../types/aegis';
import { SectionHeader } from '../ui/Badges';

interface ValidationViewProps {
  metrics: CorrelationMetrics;
  mlMetrics: RealCicidsMlMetrics;
}

export function ValidationView({ metrics, mlMetrics }: ValidationViewProps) {
  const classData = mlMetrics.supervised.labels.map((label) => {
    const cm = mlMetrics.supervised.class_metrics[label];
    return {
      label,
      precision: Math.round((cm?.precision ?? 0) * 1000) / 10,
      recall: Math.round((cm?.recall ?? 0) * 1000) / 10,
      f1: Math.round((cm?.f1_score ?? 0) * 1000) / 10,
      support: cm?.support ?? 0,
    };
  });

  const coverageStyle = (status: string) => {
    if (status === 'LOADED_REAL') return 'bg-[#35D49A]/12 text-[#35D49A] border-[#35D49A]/30';
    if (status === 'LOADED_EXTERNAL')
      return 'bg-[#00D6FF]/10 text-[#00D6FF] border-[#00D6FF]/25';
    if (status === 'LOADED_SYNTHETIC')
      return 'bg-[#F5B041]/12 text-[#F5B041] border-[#F5B041]/30';
    return 'bg-[#929DAC]/10 text-[#929DAC] border-[#929DAC]/25';
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        eyebrow="Research & Evaluation"
        title="Detection Analytics & Correlation Validation"
        description="Real measured hackathon metrics alongside transparent dataset provenance and honest CIC-IDS2017 model limitations."
      />

      {/* Hackathon Correlation KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Alert Compression Ratio
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
            {metrics.alert_compression_ratio}×
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            {metrics.raw_events_processed} raw → {metrics.incidents_created} incidents
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Attack-Stage Recall
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#00D6FF]">
            {metrics.attack_stage_recall !== null
              ? `${(metrics.attack_stage_recall * 100).toFixed(1)}%`
              : 'N/A'}
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            {metrics.attack_stage_events_detected}/{metrics.attack_stage_labeled_events} labeled
            events
            {metrics.attack_stage_category_recall !== null
              ? ` · ${metrics.attack_stages_detected}/${metrics.attack_stages_expected} labeled stage categories`
              : ' · no ground-truth stage labels'}
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            MITRE Mapping Accuracy
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#35D49A]">
            {metrics.mitre_mapping_accuracy !== null
              ? `${(metrics.mitre_mapping_accuracy * 100).toFixed(1)}%`
              : 'N/A'}
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            {metrics.mitre_correct_count}/{metrics.mitre_labeled_total} labeled events (rule-aligned
            benchmark)
          </div>
        </div>
        <div className="panel-surface rounded-lg p-5">
          <div className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#929DAC]">
            Correlation Runtime
          </div>
          <div className="mt-2 font-mono text-3xl font-medium tabular-nums text-[#F5F7FA]">
            {metrics.correlation_runtime_ms} ms
          </div>
          <div className="mt-1 text-xs text-[#929DAC]">
            Measured Python wall-clock latency
          </div>
        </div>
      </div>

      {/* Dataset Coverage Table */}
      <div className="panel-surface rounded-lg p-5">
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#00D6FF]">
          Public Dataset Coverage & Provenance
        </div>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.08] font-mono text-[10px] uppercase tracking-wider text-[#929DAC]">
              <tr>
                <th className="py-2.5 pr-4">Dataset</th>
                <th className="py-2.5 pr-4">Status</th>
                <th className="py-2.5 pr-4">Records</th>
                <th className="py-2.5">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {metrics.dataset_coverage.map((item) => (
                <tr key={item.dataset}>
                  <td className="py-3 pr-4 font-medium text-[#F5F7FA]">{item.dataset}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={`inline-flex rounded border px-2 py-0.5 font-mono text-[10px] ${coverageStyle(item.status)}`}
                    >
                      {item.status.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-3 pr-4 font-mono tabular-nums text-[#F5F7FA]">
                    {item.record_count}
                  </td>
                  <td className="py-3 text-[#929DAC]">{item.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Real CIC-IDS2017 Supervised Classifier Chart */}
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="panel-surface rounded-lg p-5 lg:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#35D49A]">
                REAL · CIC-IDS2017 TEST SET ({mlMetrics.metadata.test_samples.toLocaleString()} flows)
              </div>
              <h3 className="mt-1 text-base font-medium text-[#F5F7FA]">
                Supervised Random Forest Per-Class Precision & Recall (%)
              </h3>
            </div>
            <div className="font-mono text-xs text-[#929DAC]">
              Weighted F1:{' '}
              <span className="text-[#F5F7FA]">
                {(mlMetrics.supervised.f1_weighted * 100).toFixed(2)}%
              </span>{' '}
              · FPR:{' '}
              <span className="text-[#F5B041]">
                {(mlMetrics.supervised.benign_false_positive_rate * 100).toFixed(2)}%
              </span>
            </div>
          </div>
          <div className="mt-5 h-72 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={classData} margin={{ top: 8, right: 12, left: -12, bottom: 8 }}>
                <CartesianGrid stroke="rgba(146,157,172,0.1)" strokeDasharray="3 3" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#929DAC', fontSize: 10 }} axisLine={false} />
                <YAxis domain={[0, 100]} tick={{ fill: '#929DAC', fontSize: 10 }} axisLine={false} />
                <Tooltip
                  cursor={{ fill: 'rgba(40, 123, 255, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#0A0F18',
                    border: '1px solid rgba(146,157,172,0.2)',
                    borderRadius: 6,
                    fontSize: 11,
                  }}
                />
                <Bar dataKey="precision" name="Precision %" fill="#287BFF" radius={[3, 3, 0, 0]} />
                <Bar dataKey="recall" name="Recall %" fill="#00D6FF" radius={[3, 3, 0, 0]} />
                <Bar dataKey="f1" name="F1 %" fill="#35D49A" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Honest Anomaly Ensemble Limitations */}
        <div className="panel-surface flex flex-col justify-between rounded-lg p-5 lg:col-span-4">
          <div>
            <div className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.18em] text-[#F5B041]">
              <AlertTriangle className="h-3.5 w-3.5" />
              Honest Model Limitations
            </div>
            <h3 className="mt-2 text-base font-medium text-[#F5F7FA]">
              Anomaly Ensemble (IF + Autoencoder)
            </h3>
            <div className="mt-4 space-y-3 font-mono text-xs">
              <div className="rounded border border-white/[0.07] bg-[#0A0F18] p-3">
                <div className="text-[10px] text-[#929DAC]">BASELINE TEST (ALL ATTACKS)</div>
                <div className="mt-1 flex justify-between text-[#F5F7FA]">
                  <span>Recall</span>
                  <span>{(mlMetrics.anomaly_baseline.recall * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between text-[#F5F7FA]">
                  <span>Precision</span>
                  <span>{(mlMetrics.anomaly_baseline.precision * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between text-[#F5F7FA]">
                  <span>ROC-AUC</span>
                  <span>{mlMetrics.anomaly_baseline.roc_auc.toFixed(3)}</span>
                </div>
              </div>
              <div className="rounded border border-[#FF4057]/25 bg-[#FF4057]/[0.05] p-3">
                <div className="text-[10px] text-[#FF4057]">HOLDOUT UNSEEN ATTACK</div>
                <div className="mt-1 flex justify-between text-[#F5F7FA]">
                  <span>Recall</span>
                  <span>
                    {(mlMetrics.anomaly_holdout_unseen_attack.recall * 100).toFixed(1)}%
                  </span>
                </div>
                <div className="flex justify-between text-[#F5F7FA]">
                  <span>ROC-AUC</span>
                  <span>{mlMetrics.anomaly_holdout_unseen_attack.roc_auc.toFixed(3)}</span>
                </div>
              </div>
            </div>
          </div>
          <p className="mt-4 text-[11px] leading-relaxed text-[#929DAC]">
            {mlMetrics.metadata.rare_class_disclosure}
          </p>
        </div>
      </div>

      {/* Explicit Limitations List */}
      <div className="panel-surface rounded-lg p-5">
        <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-[#929DAC]">
          Evaluation Caveats & Disclosures
        </div>
        <ul className="mt-3 space-y-2 text-xs text-[#929DAC]">
          {metrics.limitations.map((lim, i) => (
            <li key={i} className="border-l-2 border-[#F5B041]/50 pl-3">
              {lim}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
