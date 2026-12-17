import type { APIRoute, GetStaticPaths } from "astro";
import { config } from "../../lib/config.ts";
import { errataList } from "../../lib/errata-data.ts";
import { renderErrataMarkdown, sampleErrataPins, type PinErrata } from "../../lib/errata.ts";
import { isPrimaryShard, isSampledBuild } from "../../lib/route-partition.ts";
import { assertSafeSegment } from "../../lib/safe-path.ts";

export const getStaticPaths = (() => {
  if (!isPrimaryShard()) return [];
  const pins = isSampledBuild ? sampleErrataPins(errataList) : errataList;
  return pins.map((errata) => ({
    params: { pin: assertSafeSegment(errata.pin.id, "errata/[pin].md") },
    props: { errata },
  }));
}) satisfies GetStaticPaths;

export const GET: APIRoute = ({ props }) => {
  const { errata } = props as { errata: PinErrata };
  const body = renderErrataMarkdown(errata, config.siteOrigin);
  return new Response(body, {
    headers: { "Content-Type": "text/markdown; charset=utf-8" },
  });
};
