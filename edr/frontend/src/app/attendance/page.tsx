"use client";
import { Suspense } from "react";
import View from "@/views/attendance";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
