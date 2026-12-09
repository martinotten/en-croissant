import { useEffect } from "react";
import { useAtomValue, useSetAtom } from "jotai";
import { activeTabAtom, repairedActiveTabId, tabsAtom } from "@/state/atoms/tabs";

// S-1 boot repair: a dangling active id (e.g. a corrupted "tabs" whose zod
// reset minted fresh ids while "activeTab" kept last session's id) re-pairs
// to the first tab instead of leaving every tab-scoped read dangling until
// the user clicks a tab.
export function useRepairedActiveTab() {
    const tabs = useAtomValue(tabsAtom);
    const activeTab = useAtomValue(activeTabAtom);
    const setActiveTab = useSetAtom(activeTabAtom);

    useEffect(() => {
        const repaired = repairedActiveTabId(tabs, activeTab);
        if (repaired !== activeTab) setActiveTab(repaired);
    }, [tabs, activeTab, setActiveTab]);
}
