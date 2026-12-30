const levels: Record<string, string> = {
    none: 'No notifications',
    critical: 'Critical only',
    high: 'High and critical',
    medium: 'Medium and higher',
    low: 'All severities',
};

type Props = {
    id: string;
    name?: string;
    inherited: string;
    inheritedFrom: string;
    value?: string;
    defaultValue?: string;
    onChange?: (value: string) => void;
};

export function DependencyAlertLevel({
    inherited,
    inheritedFrom,
    onChange,
    ...props
}: Props) {
    return (
        <select
            {...props}
            onChange={onChange && ((e) => onChange(e.target.value))}
            className="block h-11 w-full rounded-xl border border-border bg-muted px-3 text-sm"
        >
            <option value="">
                {inheritedFrom} ({levels[inherited] ?? inherited})
            </option>
            {Object.entries(levels).map(([value, label]) => (
                <option key={value} value={value}>
                    {label}
                </option>
            ))}
        </select>
    );
}
