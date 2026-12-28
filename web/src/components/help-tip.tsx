"use client";

import { CircleHelpIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { cn } from "@/lib/utils";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";

// Contextual help: a small "?" glyph that reveals a one-line explanation on
// hover/focus. The text lives in the `help` namespace so every concept (RoE,
// quorum, PTES phase, traffic binding …) is explained in one place and stays in
// sync across the five locales. The trigger is a real button so it is
// keyboard-focusable and announced to screen readers.
export function HelpTip({
  term,
  side,
  className,
}: {
  /** Key under the `help` namespace, e.g. "roe". */
  term: string;
  side?: "top" | "right" | "bottom" | "left";
  className?: string;
}) {
  const t = useTranslations("help");
  const label = t(term);

  return (
    <TooltipProvider delayDuration={150}>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            aria-label={label}
            className={cn(
              "inline-flex size-4 shrink-0 cursor-help items-center justify-center rounded-full align-middle text-muted-foreground/70 transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
              className,
            )}
          >
            <CircleHelpIcon className="size-3.5" aria-hidden="true" />
          </button>
        </TooltipTrigger>
        <TooltipContent side={side} className="max-w-sm text-pretty leading-relaxed">
          {label}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
