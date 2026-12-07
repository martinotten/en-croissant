import { commands } from "@/bindings";
import type { TreeNode } from "@/domain/tree/node";

export async function getOpening(root: TreeNode, position: number[]): Promise<string> {
    const fens: string[] = [root.fen];
    let currentNode = root;

    for (const index of position) {
        if (!currentNode.children || index >= currentNode.children.length) {
            break;
        }
        currentNode = currentNode.children[index];
        fens.push(currentNode.fen);
    }

    const res = await commands.getOpeningFromFens(fens);
    if (res.status !== "error") {
        return res.data;
    }

    return "";
}
