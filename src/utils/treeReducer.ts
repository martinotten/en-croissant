import type { Move } from "chessops";
import type { TreeNode } from "@/domain/tree/node";

export type ListNode = {
    position: number[];
    node: TreeNode;
};

export function* treeIterator(node: TreeNode): Generator<ListNode> {
    const stack: ListNode[] = [{ position: [], node }];
    while (stack.length > 0) {
        const { position, node } = stack.pop()!;
        yield { position, node };
        for (let i = node.children.length - 1; i >= 0; i--) {
            stack.push({ position: [...position, i], node: node.children[i] });
        }
    }
}

export function findFen(fen: string, node: TreeNode): number[] {
    const iterator = treeIterator(node);
    for (const item of iterator) {
        if (item.node.fen === fen) {
            return item.position;
        }
    }
    return [];
}

export function* treeIteratorMainLine(node: TreeNode): Generator<ListNode> {
    let current: ListNode | undefined = { position: [], node };
    while (current?.node) {
        yield current;
        current = {
            position: [...current.position, 0],
            node: current.node.children[0],
        };
    }
}

export function countMainPly(node: TreeNode): number {
    let count = 0;
    let cur = node;
    while (cur.children.length > 0) {
        count++;
        cur = cur.children[0];
    }
    return count;
}

export function getTreeStructureHash(node: TreeNode): string {
    const parts: string[] = [];
    const stack: TreeNode[] = [node];
    while (stack.length > 0) {
        const n = stack.pop()!;
        parts.push(`${n.fen}|${n.san ?? ""}|${n.halfMoves}|${n.children.length}`);
        for (let i = n.children.length - 1; i >= 0; i--) {
            stack.push(n.children[i]);
        }
    }
    return parts.join(";");
}
