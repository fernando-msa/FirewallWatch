import { Link } from "@tanstack/react-router";
import { Shield } from "lucide-react";

export function FirewallHeader() {
  return (
    <header className="border-b border-border/60 bg-background/80 backdrop-blur-md sticky top-0 z-30">
      <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between">
        <Link to="/" className="flex items-center gap-3 group">
          <div className="relative">
            <div className="absolute inset-0 bg-primary/40 blur-xl rounded-full group-hover:blur-2xl transition-all" />
            <Shield className="relative h-7 w-7 text-primary" strokeWidth={2.2} />
          </div>
          <div className="leading-tight">
            <div className="font-mono text-sm font-bold tracking-tight">FIREWATCH</div>
            <div className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
              Log Intelligence
            </div>
          </div>
        </Link>
        <div className="hidden md:flex items-center gap-2 font-mono text-xs text-muted-foreground">
          <span className="h-2 w-2 rounded-full bg-risk-low animate-pulse" />
          <span>ANÁLISE LOCAL · CHARCOAL.EMBER</span>
        </div>
      </div>
    </header>
  );
}