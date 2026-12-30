"use client";
import { Suspense } from "react";
import View from "@/views/gap-queue";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
