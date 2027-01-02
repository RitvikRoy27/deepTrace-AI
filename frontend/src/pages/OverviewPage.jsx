import StatusCard from "../components/StatusCard.jsx";

export default function OverviewPage({
  status,
  healthData,
  error,
  lastChecked,
  onRetry,
}) {
  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800/90 bg-gradient-to-br from-[#0d1522] via-[#0b111a] to-[#080d14] p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-cyan-400/45 bg-[#070d16] shadow-[0_0_24px_rgba(34,211,238,0.28)]">
              <img
                src="/deeptrace-logo.webp"
                alt="DeepTrace AI Logo"
                className="deeptrace-logo-badge h-full w-full object-contain"
              />
            </div>
            <div>
              <span className="inline-block rounded-full border border-teal-500/30 bg-teal-500/10 px-2.5 py-0.5 text-[11px] font-medium text-teal-300">
                DeepTrace AI Console
              </span>
              <h2 className="mt-2 text-xl font-semibold tracking-tight text-slate-100">
                Security Operations Overview
              </h2>
              <p className="mt-1 max-w-2xl text-sm text-slate-400">
                Centralized workspace for network telemetry, Layer-7 deep packet
                inspection, and threat visibility.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5 rounded-lg border border-slate-800 bg-[#070b12] px-4 py-3 text-xs">
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Deployment
              </p>
              <p className="mt-0.5 font-medium text-slate-200">Local SOC</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Telemetry
              </p>
              <p className="mt-0.5 font-medium text-slate-400">Unavailable</p>
            </div>
          </div>
        </div>
      </section>

      <StatusCard
        status={status}
        healthData={healthData}
        error={error}
        lastChecked={lastChecked}
        onRetry={onRetry}
      />
    </div>
  );
}
