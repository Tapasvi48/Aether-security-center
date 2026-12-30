"use client";
import { Suspense } from "react";
import View from "@/views/saved-views";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
