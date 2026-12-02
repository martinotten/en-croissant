import { atomWithStorage } from "jotai/utils";

export const soundCollectionAtom = atomWithStorage<string>(
    "sound-collection",
    "standard",
    undefined,
    {
        getOnInit: true,
    },
);

export const soundVolumeAtom = atomWithStorage<number>("sound-volume", 0.8, undefined, {
    getOnInit: true,
});
