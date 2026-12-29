"use client";
import { Suspense } from "react";
import View from "@/views/scorecards";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
