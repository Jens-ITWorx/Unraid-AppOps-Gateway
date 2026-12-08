import { LockKeyhole } from "lucide-react";
import { useUserSession } from "@/hooks/useUserSession";

export const OperatorReadOnlyBanner = () => {
  const session = useUserSession();
  if (!session.authenticated || session.permissions.some(permission => permission !== 'read')) return null;

  return (
    <div className="border-b border-amber-500/25 bg-amber-950/80 px-4 py-2 text-amber-100" role="status" aria-live="polite">
      <div className="mx-auto flex max-w-[1800px] flex-col gap-2 text-xs sm:flex-row sm:items-center sm:justify-between">
        <span className="flex items-center gap-2">
          <LockKeyhole className="h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
          Alleen lezen: je account kan status en auditinformatie bekijken. Je beheerder kan extra rechten toekennen.
        </span>
      </div>
    </div>
  );
};
