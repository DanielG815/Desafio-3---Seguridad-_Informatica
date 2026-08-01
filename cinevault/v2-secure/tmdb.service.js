// TMDB service for CineVault v2 (Seguro)
// Con manejo seguro de peticiones, timeout y saneamiento de caché

require('dotenv').config();
const axios = require('axios');

class TMDBService {
  constructor() {
    this.apiKey = process.env.TMDB_API_KEY || 'e5d86b492f30d1b695069fefdfe9abd0';
    this.baseURL = 'https://api.themoviedb.org/3';
    this.imageBaseURL = 'https://image.tmdb.org/t/p';
    this.cache = new Map();
    this.cacheTimeout = 5 * 60 * 1000; // 5 minutos
  }

  async getPopularMovies(page = 1) {
    const safePage = Math.max(1, parseInt(page) || 1);
    const cacheKey = `popular_${safePage}`;
    const cached = this.getFromCache(cacheKey);
    if (cached) return cached;

    try {
      const response = await axios.get(`${this.baseURL}/movie/popular`, {
        params: {
          api_key: this.apiKey,
          language: 'es-ES',
          page: safePage
        },
        timeout: 5000
      });

      const result = response.data;
      this.setCache(cacheKey, result);
      return result;
    } catch (error) {
      console.error('Error obteniendo películas populares:', error.message);
      return { results: [] };
    }
  }

  async searchMovies(query, page = 1) {
    if (!query || typeof query !== 'string') return { results: [] };
    const safeQuery = query.trim().slice(0, 100);
    const safePage = Math.max(1, parseInt(page) || 1);
    const cacheKey = `search_${safeQuery}_${safePage}`;
    const cached = this.getFromCache(cacheKey);
    if (cached) return cached;

    try {
      const response = await axios.get(`${this.baseURL}/search/movie`, {
        params: {
          api_key: this.apiKey,
          language: 'es-ES',
          query: safeQuery,
          page: safePage
        },
        timeout: 5000
      });

      const result = response.data;
      this.setCache(cacheKey, result);
      return result;
    } catch (error) {
      console.error('Error buscando películas:', error.message);
      return { results: [] };
    }
  }

  async getMovieDetails(movieId) {
    const safeMovieId = parseInt(movieId);
    if (isNaN(safeMovieId) || safeMovieId <= 0) {
      throw new Error('ID de película inválido');
    }

    const cacheKey = `movie_${safeMovieId}`;
    const cached = this.getFromCache(cacheKey);
    if (cached) return cached;

    try {
      const response = await axios.get(`${this.baseURL}/movie/${safeMovieId}`, {
        params: {
          api_key: this.apiKey,
          language: 'es-ES',
          append_to_response: 'credits,videos,images'
        },
        timeout: 5000
      });

      const result = response.data;
      this.setCache(cacheKey, result);
      return result;
    } catch (error) {
      console.error(`Error obteniendo detalles de película ${safeMovieId}:`, error.message);
      throw new Error('Película no encontrada o error de TMDB');
    }
  }

  async getMovieImages(movieId) {
    const safeMovieId = parseInt(movieId);
    if (isNaN(safeMovieId) || safeMovieId <= 0) return { backdrops: [], posters: [] };

    try {
      const response = await axios.get(`${this.baseURL}/movie/${safeMovieId}/images`, {
        params: {
          api_key: this.apiKey
        },
        timeout: 5000
      });

      return response.data;
    } catch (error) {
      console.error(`Error obteniendo imágenes de película ${safeMovieId}:`, error.message);
      return { backdrops: [], posters: [] };
    }
  }

  getImageURL(path, size = 'w500') {
    if (!path || typeof path !== 'string') return null;
    const allowedSizes = ['w92', 'w154', 'w185', 'w342', 'w500', 'w780', 'original'];
    const safeSize = allowedSizes.includes(size) ? size : 'w500';
    return `${this.imageBaseURL}/${safeSize}${path.startsWith('/') ? path : '/' + path}`;
  }

  getFromCache(key) {
    const cached = this.cache.get(key);
    if (cached && Date.now() - cached.timestamp < this.cacheTimeout) {
      return cached.data;
    }
    this.cache.delete(key);
    return null;
  }

  setCache(key, data) {
    this.cache.set(key, {
      data: data,
      timestamp: Date.now()
    });
  }

  clearCache() {
    this.cache.clear();
  }
}

module.exports = TMDBService;
