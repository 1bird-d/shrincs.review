import type { APIRoute, GetStaticPaths } from "astro";
import { errataGeneratedAt, errataList } from "../../lib/errata-data.ts";
import { renderErrataJson, sampleErrataPins, type PinErrata } from "../../lib/errata.ts";
import { isPrimaryShard, isSampledBuild } from "../../lib/route-partition.ts";
import { assertSafeSegment } from "../../lib/safe-path.ts";

export const getStaticPaths = (() => {
  if (!isPrimaryShard()) return [];
  const pins = isSampledBuild ? sampleErrataPins(errataList) : errataList;
  return pins.map((errata) => ({
    params: { pin: assertSafeSegment(errata.pin.id, "errata/[pin].json") },
    props: { errata },
  }));
}) satisfies GetStaticPaths;

export const GET: APIRoute = ({ props }) => {
  const { errata } = props as { errata: PinErrata };
  const payload = renderErrataJson(errata, errataGeneratedAt);
  return new Response(`${JSON.stringify(payload, null, 2)}\n`, {
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
};
