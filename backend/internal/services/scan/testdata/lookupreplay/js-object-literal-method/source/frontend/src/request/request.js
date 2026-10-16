import axios from 'axios';
import errorHandler from './errorHandler';

const request = {
  m0: async ({ entity }) => {
    const response = await axios.get(entity + '/m0');
    return response.data;
  },
  m1: async ({ entity }) => {
    const response = await axios.get(entity + '/m1');
    return response.data;
  },
  m2: async ({ entity }) => {
    const response = await axios.get(entity + '/m2');
    return response.data;
  },
  m3: async ({ entity }) => {
    const response = await axios.get(entity + '/m3');
    return response.data;
  },
  m4: async ({ entity }) => {
    const response = await axios.get(entity + '/m4');
    return response.data;
  },
  m5: async ({ entity }) => {
    const response = await axios.get(entity + '/m5');
    return response.data;
  },
  m6: async ({ entity }) => {
    const response = await axios.get(entity + '/m6');
    return response.data;
  },
  m7: async ({ entity }) => {
    const response = await axios.get(entity + '/m7');
    return response.data;
  },
  m8: async ({ entity }) => {
    const response = await axios.get(entity + '/m8');
    return response.data;
  },
  m9: async ({ entity }) => {
    const response = await axios.get(entity + '/m9');
    return response.data;
  },
  m10: async ({ entity }) => {
    const response = await axios.get(entity + '/m10');
    return response.data;
  },
  m11: async ({ entity }) => {
    const response = await axios.get(entity + '/m11');
    return response.data;
  },
  m12: async ({ entity }) => {
    const response = await axios.get(entity + '/m12');
    return response.data;
  },
  m13: async ({ entity }) => {
    const response = await axios.get(entity + '/m13');
    return response.data;
  },
  m14: async ({ entity }) => {
    const response = await axios.get(entity + '/m14');
    return response.data;
  },
  m15: async ({ entity }) => {
    const response = await axios.get(entity + '/m15');
    return response.data;
  },
  m16: async ({ entity }) => {
    const response = await axios.get(entity + '/m16');
    return response.data;
  },
  m17: async ({ entity }) => {
    const response = await axios.get(entity + '/m17');
    return response.data;
  },
  m18: async ({ entity }) => {
    const response = await axios.get(entity + '/m18');
    return response.data;
  },
  m19: async ({ entity }) => {
    const response = await axios.get(entity + '/m19');
    return response.data;
  },
  m20: async ({ entity }) => {
    const response = await axios.get(entity + '/m20');
    return response.data;
  },
  m21: async ({ entity }) => {
    const response = await axios.get(entity + '/m21');
    return response.data;
  },
  m22: async ({ entity }) => {
    const response = await axios.get(entity + '/m22');
    return response.data;
  },
  m23: async ({ entity }) => {
    const response = await axios.get(entity + '/m23');
    return response.data;
  },
  delete: async ({ entity, id }) => {
    const response = await axios.delete(entity + '/delete/' + id);
    return response.data;
  },
  n0: async ({ entity }) => {
    return axios.get(entity);
  },
  n1: async ({ entity }) => {
    return axios.get(entity);
  },
  n2: async ({ entity }) => {
    return axios.get(entity);
  },
  n3: async ({ entity }) => {
    return axios.get(entity);
  },
  n4: async ({ entity }) => {
    return axios.get(entity);
  },
  n5: async ({ entity }) => {
    return axios.get(entity);
  },
  n6: async ({ entity }) => {
    return axios.get(entity);
  },
  n7: async ({ entity }) => {
    return axios.get(entity);
  },
  n8: async ({ entity }) => {
    return axios.get(entity);
  },
  n9: async ({ entity }) => {
    return axios.get(entity);
  },
  n10: async ({ entity }) => {
    return axios.get(entity);
  },
  n11: async ({ entity }) => {
    return axios.get(entity);
  },
  n12: async ({ entity }) => {
    return axios.get(entity);
  },
  n13: async ({ entity }) => {
    return axios.get(entity);
  },
  n14: async ({ entity }) => {
    return axios.get(entity);
  },
  n15: async ({ entity }) => {
    return axios.get(entity);
  },
  n16: async ({ entity }) => {
    return axios.get(entity);
  },
  n17: async ({ entity }) => {
    return axios.get(entity);
  },
  n18: async ({ entity }) => {
    return axios.get(entity);
  },
  n19: async ({ entity }) => {
    return axios.get(entity);
  },
  n20: async ({ entity }) => {
    return axios.get(entity);
  },
  n21: async ({ entity }) => {
    return axios.get(entity);
  },
  n22: async ({ entity }) => {
    return axios.get(entity);
  },
  n23: async ({ entity }) => {
    return axios.get(entity);
  },
  n24: async ({ entity }) => {
    return axios.get(entity);
  },
  n25: async ({ entity }) => {
    return axios.get(entity);
  },
  n26: async ({ entity }) => {
    return axios.get(entity);
  },
  n27: async ({ entity }) => {
    return axios.get(entity);
  },
  n28: async ({ entity }) => {
    return axios.get(entity);
  },
  n29: async ({ entity }) => {
    return axios.get(entity);
  },
};
export default request;
