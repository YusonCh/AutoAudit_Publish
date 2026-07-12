const steps = ["Auditing", "Analyzing", "Reporting", "Done"];

export function ProgressStepper({ progress }: { progress: number }) {
  return (
    <div className="space-y-2">
      <div className="h-1 w-full rounded-full bg-slate-300 dark:bg-slate-700">
        <div
          className="h-full rounded-full bg-gradient-to-r from-brand-light via-warning to-success transition-all duration-300 ease-smooth"
          style={{ width: `${progress}%` }}
        />
      </div>
      <div className="grid grid-cols-4 text-center text-xs text-text-muted-light dark:text-text-muted-dark">
        {steps.map((step) => (
          <span key={step}>{step}</span>
        ))}
      </div>
    </div>
  );
}
