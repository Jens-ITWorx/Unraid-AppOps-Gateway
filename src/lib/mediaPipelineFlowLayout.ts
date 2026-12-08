import type { MediaPipelineEdge, MediaPipelineNode } from "../types/appops";

export interface FlowPlacedNode {
  node: MediaPipelineNode;
  x: number;
  y: number;
}

export interface FlowPlacedEdge {
  edge: MediaPipelineEdge;
  index: number;
  path: string;
  labelX: number;
  labelY: number;
}

export interface FlowLane {
  nodeIds: string[];
  y: number;
  height: number;
}

export interface MediaPipelineFlowLayout {
  nodes: FlowPlacedNode[];
  edges: FlowPlacedEdge[];
  unresolvedEdges: MediaPipelineEdge[];
  lanes: FlowLane[];
  width: number;
  height: number;
  nodeWidth: number;
  nodeHeight: number;
}

/** Lay out only the supplied topology. Disconnected components receive separate lanes. */
export function buildMediaPipelineFlowLayout(nodes: MediaPipelineNode[], edges: MediaPipelineEdge[]): MediaPipelineFlowLayout {
  const nodeWidth = 204;
  const nodeHeight = 172;
  const columnGap = 144;
  const rowGap = 24;
  const padding = 24;
  const uniqueNodes = nodes.filter((node, index) => nodes.findIndex(other => other.id === node.id) === index);
  const byId = new Map(uniqueNodes.map(node => [node.id, node]));
  const outgoing = new Map(uniqueNodes.map(node => [node.id, new Set<string>()]));
  const neighbours = new Map(uniqueNodes.map(node => [node.id, new Set<string>()]));
  const validEdges = edges.flatMap((edge, index) => {
    if (!byId.has(edge.from) || !byId.has(edge.to)) return [];
    outgoing.get(edge.from)!.add(edge.to);
    neighbours.get(edge.from)!.add(edge.to);
    neighbours.get(edge.to)!.add(edge.from);
    return [{ edge, index }];
  });
  const unresolvedEdges = edges.filter(edge => !byId.has(edge.from) || !byId.has(edge.to));

  // Collapse cycles before ranking so malformed or future topology always terminates.
  const order = new Map<string, number>();
  const low = new Map<string, number>();
  const stack: string[] = [];
  const onStack = new Set<string>();
  const clusters: string[][] = [];
  const visit = (id: string) => {
    order.set(id, order.size);
    low.set(id, order.get(id)!);
    stack.push(id);
    onStack.add(id);
    for (const target of outgoing.get(id)!) {
      if (!order.has(target)) {
        visit(target);
        low.set(id, Math.min(low.get(id)!, low.get(target)!));
      } else if (onStack.has(target)) {
        low.set(id, Math.min(low.get(id)!, order.get(target)!));
      }
    }
    if (low.get(id) === order.get(id)) {
      const cluster: string[] = [];
      let member: string;
      do {
        member = stack.pop()!;
        onStack.delete(member);
        cluster.push(member);
      } while (member !== id);
      clusters.push(cluster);
    }
  };
  for (const node of uniqueNodes) if (!order.has(node.id)) visit(node.id);
  const clusterById = new Map(clusters.flatMap((cluster, index) => cluster.map(id => [id, index] as const)));
  const clusterEdges = clusters.map(() => new Set<number>());
  const incoming = clusters.map(() => 0);
  for (const { edge } of validEdges) {
    const from = clusterById.get(edge.from)!;
    const to = clusterById.get(edge.to)!;
    if (from !== to && !clusterEdges[from].has(to)) {
      clusterEdges[from].add(to);
      incoming[to]++;
    }
  }
  const ranks = clusters.map(() => 0);
  const ready = incoming.flatMap((count, index) => count === 0 ? [index] : []);
  for (let index = 0; index < ready.length; index++) {
    const from = ready[index];
    for (const to of clusterEdges[from]) {
      ranks[to] = Math.max(ranks[to], ranks[from] + 1);
      if (--incoming[to] === 0) ready.push(to);
    }
  }

  const components: string[][] = [];
  const seen = new Set<string>();
  for (const node of uniqueNodes) {
    if (seen.has(node.id)) continue;
    const connected = [node.id];
    seen.add(node.id);
    for (let index = 0; index < connected.length; index++) {
      for (const neighbour of neighbours.get(connected[index])!) {
        if (!seen.has(neighbour)) {
          seen.add(neighbour);
          connected.push(neighbour);
        }
      }
    }
    components.push(uniqueNodes.filter(item => connected.includes(item.id)).map(item => item.id));
  }

  const placedNodes: FlowPlacedNode[] = [];
  const lanes: FlowLane[] = [];
  let nextY = padding;
  let maxRank = 0;
  for (const nodeIds of components) {
    const columns = new Map<number, string[]>();
    for (const id of nodeIds) {
      const rank = ranks[clusterById.get(id)!];
      maxRank = Math.max(maxRank, rank);
      columns.set(rank, [...(columns.get(rank) || []), id]);
    }
    const rows = Math.max(...Array.from(columns.values(), ids => ids.length));
    const height = 68 + rows * nodeHeight + (rows - 1) * rowGap + padding;
    lanes.push({ nodeIds, y: nextY, height });
    for (const [rank, ids] of [...columns.entries()].sort(([first], [second]) => first - second)) {
      ids.forEach((id, row) => placedNodes.push({
        node: byId.get(id)!,
        x: padding + rank * (nodeWidth + columnGap),
        y: nextY + 68 + (rows - ids.length) * (nodeHeight + rowGap) / 2 + row * (nodeHeight + rowGap),
      }));
    }
    nextY += height + 18;
  }

  const placedById = new Map(placedNodes.map(node => [node.node.id, node]));
  const laneById = new Map(lanes.flatMap(lane => lane.nodeIds.map(id => [id, lane] as const)));
  let hasReturnEdge = false;
  const placedEdges = validEdges.map(({ edge, index }): FlowPlacedEdge => {
    const from = placedById.get(edge.from)!;
    const to = placedById.get(edge.to)!;
    const startX = from.x + nodeWidth;
    const startY = from.y + nodeHeight / 2;
    const endX = to.x;
    const endY = to.y + nodeHeight / 2;
    if (to.x <= from.x) {
      hasReturnEdge = true;
      const turnX = Math.max(startX, to.x + nodeWidth) + 48;
      const targetX = to.x + nodeWidth;
      const targetY = edge.from === edge.to ? endY + 44 : endY;
      return {
        edge, index,
        path: `M ${startX} ${startY} C ${turnX} ${startY - 36}, ${turnX} ${targetY + 36}, ${targetX} ${targetY}`,
        labelX: turnX + 12,
        labelY: (startY + targetY) / 2,
      };
    }
    if (to.x - from.x > nodeWidth + columnGap) {
      const railY = laneById.get(edge.from)!.y + 46;
      return {
        edge, index,
        path: `M ${startX} ${startY} C ${startX + 28} ${startY}, ${startX + 28} ${railY}, ${startX + 48} ${railY} L ${endX - 48} ${railY} C ${endX - 28} ${railY}, ${endX - 28} ${endY}, ${endX} ${endY}`,
        labelX: (startX + endX) / 2,
        labelY: railY,
      };
    }
    const midpoint = (startX + endX) / 2;
    return {
      edge, index,
      path: `M ${startX} ${startY} C ${midpoint} ${startY}, ${midpoint} ${endY}, ${endX} ${endY}`,
      labelX: midpoint,
      labelY: (startY + endY) / 2 - 22,
    };
  });
  return {
    nodes: placedNodes, edges: placedEdges, unresolvedEdges, lanes,
    width: padding * 2 + (maxRank + 1) * nodeWidth + maxRank * columnGap + (hasReturnEdge ? 128 : 0),
    height: Math.max(nextY - 18 + padding, padding * 2), nodeWidth, nodeHeight,
  };
}
