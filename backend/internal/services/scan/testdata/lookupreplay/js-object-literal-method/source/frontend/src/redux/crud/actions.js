import request from '@/request/request';
export const remove = (entity, id) => request.delete({ entity, id });
