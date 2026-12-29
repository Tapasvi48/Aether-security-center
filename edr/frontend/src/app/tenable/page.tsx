"use client";
import { Suspense } from "react";
import View from "@/views/tenable";

export default function Page() {
  return (
    <Suspense>
      <View />
    </Suspense>
  );
}
