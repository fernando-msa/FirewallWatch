import { useCallback, useRef, useState } from "react";
import { UploadCloud, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";

interface Props {
  onFile: (file: File) => void | Promise<void>;
  loading?: boolean;
}

export function UploadZone({ onFile, loading }: Props) {
  const [drag, setDrag] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const handleFiles = useCallback(
    (files: FileList | null) => {
      if (!files || files.length === 0) return;
      const file = files[0];
      if (file) void onFile(file);
    },
    [onFile],
  );

  return (
    <div
      onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
      onDragLeave={() => setDrag(false)}
      onDrop={(e) => { e.preventDefault(); setDrag(false); handleFiles(e.dataTransfer.files); }}
      onClick={() => inputRef.current?.click()}
      className={cn(
        "group relative cursor-pointer rounded-2xl border-2 border-dashed transition-all overflow-hidden",
        "bg-surface/40 hover:bg-surface/60",
        drag ? "border-primary ember-glow scale-[1.01]" : "border-border hover:border-primary/60",
        "px-8 py-16 flex flex-col items-center text-center",
      )}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".txt,.log,.csv,text/plain,text/csv"
        className="hidden"
        onChange={(e) => handleFiles(e.target.files)}
      />
      <div className="relative mb-5">
        <div className="absolute inset-0 bg-primary/30 blur-2xl rounded-full" />
        {loading ? (
          <Loader2 className="relative h-14 w-14 text-primary animate-spin" />
        ) : (
          <UploadCloud className="relative h-14 w-14 text-primary" strokeWidth={1.8} />
        )}
      </div>
      <h3 className="font-mono text-xl font-bold mb-2">
        {loading ? "Analisando logs…" : "Arraste seu arquivo de log"}
      </h3>
      <p className="text-sm text-muted-foreground max-w-md">
        Suporta <span className="font-mono text-primary">.txt</span>,{" "}
        <span className="font-mono text-primary">.log</span> e{" "}
        <span className="font-mono text-primary">.csv</span> · iptables, pfSense, Cisco ASA, FortiGate ou genérico
      </p>
      <div className="mt-6 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-primary/10 border border-primary/30 font-mono text-xs text-primary">
        ou clique para selecionar
      </div>
    </div>
  );
}