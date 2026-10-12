import { useCallback, useState } from 'react'

export const DEFAULT_PAGE_SIZE_OPTIONS = [10, 20, 50, 100]

export function useServerPagination(initialPageSize = 10) {
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(initialPageSize)

  const handlePageChange = useCallback((nextPage: number, nextPageSize: number) => {
    if (nextPageSize !== pageSize) {
      setPageSize(nextPageSize)
      setPage(1)
      return
    }
    setPage(nextPage)
  }, [pageSize])

  return {
    page,
    pageSize,
    setPage,
    handlePageChange,
  }
}
