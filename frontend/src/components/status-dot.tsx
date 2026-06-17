interface StatusDotProps {
  active: boolean
}

export function StatusDot({ active }: StatusDotProps) {
  return (
    <span className="relative flex h-2 w-2 shrink-0">
      {active && <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>}
      <span className={`relative inline-flex rounded-full h-2 w-2 ${active ? 'bg-emerald-500' : 'bg-gray-300'}`}></span>
    </span>
  )
}
