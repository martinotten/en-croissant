import type { TreeNode } from "@/domain/tree/node";

export function isPrefix<T>(shorter: T[], longer: T[]): boolean {
    if (shorter.length > longer.length) {
        return false;
    }
    for (let i = 0; i < shorter.length; i++) {
        if (shorter[i] !== longer[i]) {
            return false;
        }
    }
    return true;
}

export function hasMorePriority(position1: number[], position2: number[]): boolean {
    if (isPrefix(position1, position2)) {
        return true;
    }

    // remove common beggining of the arrays
    let i = 0;
    while (i < position1.length && i < position2.length && position1[i] === position2[i]) {
        i++;
    }

    return position1[i] < position2[i];
}

/** Resolves a tree path, falling back to the last valid ancestor for stale positions. */
export function getNodeAtPath(node: TreeNode, path: number[]): TreeNode {
    let currentNode = node;
    for (const index of path) {
        if (!currentNode.children || index >= currentNode.children.length) return currentNode;
        currentNode = currentNode.children[index];
    }
    return currentNode;
}
