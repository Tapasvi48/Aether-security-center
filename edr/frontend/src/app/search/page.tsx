"use client";
import { Suspense } from "react";
import View from "@/views/search";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
