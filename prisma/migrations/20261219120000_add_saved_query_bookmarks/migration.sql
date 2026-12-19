-- CreateTable: Resumable saved-query bookmarks (#504)
-- Stores normalized query parameters only; never stores query result data.
CREATE TABLE "SavedQueryBookmark" (
    "id" TEXT NOT NULL,
    "contractVersion" VARCHAR(64) NOT NULL DEFAULT 'saved-query-bookmark.v1',
    "keyVersion" INTEGER NOT NULL DEFAULT 0,
    "userId" TEXT NOT NULL,
    "tenantId" TEXT,
    "network" VARCHAR(64) NOT NULL,
    "resource" VARCHAR(64) NOT NULL,
    "resourceVersion" VARCHAR(64) NOT NULL,
    "queryDigest" VARCHAR(64) NOT NULL,
    "normalizedFilter" JSONB NOT NULL,
    "normalizedSort" JSONB NOT NULL,
    "cursor" VARCHAR(1024),
    "oneTimeUse" BOOLEAN NOT NULL DEFAULT false,
    "label" VARCHAR(120),
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "consumedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SavedQueryBookmark_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "SavedQueryBookmark_userId_expiresAt_idx" ON "SavedQueryBookmark"("userId", "expiresAt");

-- CreateIndex
CREATE INDEX "SavedQueryBookmark_tenantId_resource_expiresAt_idx" ON "SavedQueryBookmark"("tenantId", "resource", "expiresAt");

-- CreateIndex
CREATE INDEX "SavedQueryBookmark_queryDigest_idx" ON "SavedQueryBookmark"("queryDigest");
