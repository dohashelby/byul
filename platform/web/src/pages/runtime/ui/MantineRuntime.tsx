import { Anchor, Badge, DEFAULT_THEME, Group, MantineProvider, SimpleGrid, Stack, Stat, Table, Text, Title, UnstyledButton, createTheme } from "@mantine/core";
import type { MantineColorsTuple } from "@mantine/core";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import type { RuntimeEvent } from "../../../api/types";
import { Time } from "../../../components/Value";
import { formatLocal } from "../../../lib/time";
import { attributionFor, eventResult, eventTitle, isExample, outcomeText, sourceText, type ResultKey } from "./eventDisplay";
import { Sparkline } from "./Panels";
import { RuntimeIndicator, RuntimeSourceLabel, type IndicatorTone } from "./RuntimeIndicator";
import type { useRuntimeView } from "./ViewControls";
import "./mantine-vendor.css";
import s from "./mantine-runtime.module.css";

const theme = createTheme({
  components: { Badge: Badge.extend({ classNames: { label: s.badgeLabel } }) },
  primaryColor: "byul",
  colors: { byul: [...DEFAULT_THEME.colors.indigo.slice(0, 9), "#05123B"] as unknown as MantineColorsTuple },
  primaryShade: { light: 9, dark: 3 },
  fontFamily: "var(--font-sans)",
});
const refreshOptions = { "0": "끔", "10000": "10초", "30000": "30초", "60000": "1분" };
type RuntimeStatus = ResultKey | "attention" | "healthy" | "sole" | "candidate";

const indicatorTones: Record<RuntimeStatus, IndicatorTone> = {
  allowed: "plain", denied: "blocked", engine_rejected: "blocked", invalid: "attention", enforce_attempted: "info",
  observed: "plain", network: "blocked", detected: "detected", error: "error", unknown: "muted",
  attention: "attention", healthy: "plain", sole: "strong", candidate: "muted",
};

function StatusLabel({ state, children }: { state: RuntimeStatus; children: ReactNode }) {
  return <RuntimeIndicator state={state} tone={indicatorTones[state]}>{children}</RuntimeIndicator>;
}


function getScheme(): "light" | "dark" {
  const choice = document.documentElement.dataset.theme;
  if (choice === "dark" || choice === "light") return choice;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function MantineRuntime({ label, children }: { label: string; children: ReactNode }) {
  const [scheme, setScheme] = useState(getScheme);
  const root = useRef<HTMLElement>(null);
  useEffect(() => {
    const media = window.matchMedia?.("(prefers-color-scheme: dark)");
    const sync = () => setScheme(getScheme());
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, { attributeFilter: ["data-theme"] });
    media?.addEventListener?.("change", sync);
    return () => { observer.disconnect(); media?.removeEventListener?.("change", sync); };
  }, []);

  return <section ref={root} className={`runtime-mantine ${s.root}`} aria-label={label}>
    <MantineProvider theme={theme} cssVariablesSelector=".runtime-mantine" withCssVariables={false} withGlobalClasses={false}
      forceColorScheme={scheme} getRootElement={() => root.current ?? undefined}>
      <Stack data-mantine-color-scheme={scheme} gap="lg" className={s.content}>{children}</Stack>
    </MantineProvider>
  </section>;
}

type Controls = {
  view: ReturnType<typeof useRuntimeView>;
  updated: number;
  targets: (string | null | undefined)[];
  retry: () => void;
};

export function RuntimeTitle({ title, example, view, updated, retry, actions, filters }: Omit<Controls, "targets"> & { title: string; example: boolean; actions?: ReactNode; filters?: ReactNode }) {
  return <Group justify="space-between" gap="sm" data-runtime-align="title">
    <Group gap="xs"><Title order={1} size="h3">{title}</Title>
      {example && <Badge component="span" variant="light" color="gray" radius="xs" className={s.example}>예시 데이터</Badge>}
    </Group>
    {filters}
    {actions}
    <Group gap="xs" className={s.refresh}>
      {updated > 0 && <time dateTime={new Date(updated).toISOString()}>마지막 갱신 {formatLocal(new Date(updated).toISOString())}</time>}
      <label>자동 갱신 <select value={view.interval} onChange={(e) => view.patch({ refresh: e.target.value })}>
        {Object.entries(refreshOptions).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
      </select></label>
      <UnstyledButton type="button" className={s.textButton} onClick={retry}>지금 갱신</UnstyledButton>
    </Group>
  </Group>;
}

export function TargetFilter({ view, targets }: Pick<Controls, "view" | "targets">) {
  const choices = [...new Set([...targets, view.selectedTarget].filter((value): value is string => Boolean(value)))];
  return <label>대상 <select value={view.selectedTarget ?? ""} disabled={Boolean(view.env)}
    onChange={(e) => view.patch({ target: e.target.value || null, page: null })}>
    <option value="">전체 대상</option>
    {choices.map((target) => <option key={target} value={target}>{target}</option>)}
  </select></label>;
}

export function RuntimeSection({ title, info, to, children, kind }: {
  title: string; info?: string; to?: string; children: ReactNode; kind?: "table" | "chart";
}) {
  return <article className={s.section} data-runtime-align={kind}>
    <Group justify="space-between" gap="xs">
      <Group gap="xs"><Title order={2} size="h5">{title}</Title>
        {info && <button type="button" title={info} aria-label={info} className={s.info}>ⓘ</button>}
      </Group>
      {to && <Anchor component={Link} to={to} size="sm" aria-label={`${title} 목록 보기`}>목록 →</Anchor>}
    </Group>
    <div className={kind === "chart" ? s.chartFrame : undefined}>{children}</div>
  </article>;
}

export function MantineResult({ event }: { event: RuntimeEvent }) {
  const result = eventResult(event);
  return <StatusLabel state={result}>{outcomeText(result)}</StatusLabel>;
}

export function ProtectionBadge({ state }: { state: "error" | "attention" | "healthy" | "unknown" }) {
  return <StatusLabel state={state}>{{ error: "통제 장애", attention: "확인 필요", healthy: "정상", unknown: "미수집" }[state]}</StatusLabel>;
}

export function MantineAttribution({ state }: { state: "sole" | "candidate" | "unknown" }) {
  return <StatusLabel state={state}><strong>{{ sole: "단독", candidate: "후보", unknown: "모름" }[state]}</strong></StatusLabel>;
}

export type Metric = {
  title: string; value: number | null; label: string; to: string; detail?: string | false;
  valueLabel: string; samples: number[]; meaning?: ResultKey | "sole";
  basis?: string; info?: string; secondary?: ReactNode;
};

export function RuntimeMetrics({ metrics, compact = false }: { metrics: Metric[]; compact?: boolean }) {
  return <SimpleGrid cols={{ base: 2, sm: metrics.length }} spacing="md" className={`${s.metrics} ${compact ? s.supplement : s.headline}`} aria-label={compact ? "사건 분류별 지표" : "운영 지표"} data-runtime-align="metrics">
    {metrics.map(({ title, value, label, valueLabel, to, detail, samples, basis, info, secondary, meaning = "allowed" }) =>
      <div key={title} className={s.statCard} data-result={meaning}>
      <Anchor component={Link} to={to} title={[info, basis].filter(Boolean).join(" · ")} aria-label={label} className={s.metric}>
        <div className={s.metricCopy}>
          <Text size="sm" fw={600}>{title}</Text>
          {value === null
            ? <Text size="sm" className={s.missing}>미수집</Text>
            : <Stat size="md" classNames={{ value: s.metricNumber }} value={value} prefix={<span className={s.announced}>{valueLabel} </span>} />}
          {detail && <Text size="xs" className={s.missing}>{detail}</Text>}
          {basis && <span className={s.announced}>{basis}</span>}
        </div>
        {!compact && value !== null && samples.length > 1 && <div className={s.metricTrend} data-result={meaning}><Sparkline samples={samples} backdrop={s.spark} /></div>}
      </Anchor>
      {secondary}
      </div>)}
  </SimpleGrid>;
}

export function RecentEvents({ events, eventPath, onEvent }: { events: RuntimeEvent[]; eventPath: string; onEvent: (id: string) => void }) {
  if (!events.length) return null;
  return <section className={s.section} data-runtime-align="table">
    <Group justify="space-between" gap="xs">
      <Title order={2} size="h5">최근 중요 사건</Title>
      <Anchor component={Link} to={eventPath} size="sm">사건 로그 →</Anchor>
    </Group>
    <Table withTableBorder highlightOnHover verticalSpacing="xs" horizontalSpacing="sm" className={s.table} aria-label="최근 중요 사건">
      <Table.Thead><Table.Tr>{["시각", "대상", "출처", "사건", "판정", "귀속"].map((col) =>
        <Table.Th key={col} scope="col">{col}</Table.Th>)}</Table.Tr></Table.Thead>
      <Table.Tbody>{events.map((event) => {
        const attribution = attributionFor(event);
        return <Table.Tr key={event.event_id} onClick={() => onEvent(event.event_id)} className={s.clickable}>
          <Table.Td><Time iso={event.occurred_at ?? event.recorded_at} /></Table.Td>
          <Table.Td className={s.targetCell} title={event.target_ref ?? undefined}>{event.target_ref ?? "미확인"}</Table.Td>
          <Table.Td>{sourceText(event.source)}</Table.Td>
          <Table.Td><UnstyledButton type="button" className={s.eventLink}>{eventTitle(event)}</UnstyledButton></Table.Td>
          <Table.Td><MantineResult event={event} />{isExample(event) && <> <RuntimeSourceLabel variant="example">예시</RuntimeSourceLabel></>}</Table.Td>
          <Table.Td>{attribution ? <MantineAttribution state={attribution.state} /> : "—"}</Table.Td>
        </Table.Tr>;
      })}</Table.Tbody>
    </Table>
  </section>;
}
