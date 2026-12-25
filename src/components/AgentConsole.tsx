import React, { useEffect, useRef, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import type { ConsoleLogEntry } from '../types';

interface AgentConsoleProps {
  logs: ConsoleLogEntry[];
  cycleProgress: number;
  running: boolean;
  onExpand: () => void;
  onSelectLog: (log: ConsoleLogEntry) => void;
}

const TONE_CLASSES: Record<ConsoleLogEntry['tone'], string> = {
  green: 'text-[#1cff8a]',
  white: 'text-[#dbeafe]',
  red: 'text-[#ff5d73]',
  amber: 'text-[#ffb443]',
  cyan: 'text-[#55e8ff]',
};

function formatLocalTime(iso: string | undefined, fallback: string): string {
  if (iso) {
    const parsed = new Date(iso);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    }
  }
  return fallback;
}

function getCurrentLocalTime(): string {
  return new Date().toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export const AgentConsole: React.FC<AgentConsoleProps> = ({
  logs,
  cycleProgress,
  running,
  onExpand,
  onSelectLog,
}) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [currentTime, setCurrentTime] = useState<string>(() => getCurrentLocalTime());

  // Show most recent entries comfortably, auto-scrolling smoothly to latest
  const visibleLogs = logs.slice(-20);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setCurrentTime(getCurrentLocalTime());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [visibleLogs.length]);

  const progressPct = Math.max(12, Math.min(100, cycleProgress));

  return (
    <div className="relative flex flex-col w-full h-full px-5 pt-3 pb-3 select-none">
      {/* Header Row matching reference: glowing green dot + ShieldX Console + live clock + right chevron */}
      <div className="flex items-center justify-between pb-2.5 border-b border-[#00d9ff]/15">
        <div className="flex items-center gap-2.5">
          <span
            className="w-3.5 h-3.5 rounded-full shrink-0"
            style={{
              backgroundColor: running ? '#00ff88' : '#ffaa2b',
              boxShadow: running
                ? '0 0 12px #00ff88, 0 0 22px rgba(0,255,136,0.65)'
                : '0 0 12px #ffaa2b',
            }}
          />
          <h2 className="font-display text-[20px] sm:text-[22px] font-semibold tracking-wide text-white leading-none">
            ShieldX Console
          </h2>
        </div>

        <div className="flex items-center gap-2.5">
          <span
            className="font-mono text-[15px] sm:text-[16px] text-[#18f289] tabular-nums tracking-wider"
            title="Current local time"
          >
            {currentTime}
          </span>
          <button
            type="button"
            onClick={onExpand}
            aria-label="Open full agent reasoning console and controls"
            title="Open Reasoning Console & Controls"
            className="p-1 text-[#00d9ff] hover:text-white transition-colors cursor-pointer rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-[#00d9ff]"
          >
            <ChevronRight className="w-6 h-6" strokeWidth={2.5} />
          </button>
        </div>
      </div>

      {/* Terminal Output */}
      <div
        ref={scrollRef}
        className="flex-1 overflow-y-auto cyber-scroll py-2.5 pr-2 space-y-1 font-mono text-[16px] sm:text-[17px] leading-[1.52]"
      >
        {visibleLogs.map((log) => (
          <button
            key={log.id}
            type="button"
            onClick={() => onSelectLog(log)}
            className="w-full text-left flex items-start gap-3 rounded px-1 -mx-1 hover:bg-[#00d9ff]/10 transition-colors cursor-pointer"
          >
            <span className="text-[#18f289] tabular-nums shrink-0">
              [{formatLocalTime(log.timestamp, log.timeShort)}]
            </span>
            <span className={`${TONE_CLASSES[log.tone]} truncate`}>
              {log.message}
            </span>
          </button>
        ))}
      </div>

      {/* Bottom progress scan line matching reference image */}
      <div className="console-scan-bar mt-1.5 h-[4px] w-full rounded-full bg-[#092b4c]/70">
        <div
          className="console-scan-segment h-full rounded-full"
          style={{
            width: '28%',
            transform: `translateX(${(progressPct / 100) * 255}%)`,
            background: 'linear-gradient(90deg, rgba(0,217,255,0.25) 0%, #00f59b 55%, #3bf6ff 100%)',
            boxShadow: '0 0 12px #00f59b',
          }}
        />
      </div>
    </div>
  );
};
